package engine

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/pkg/audit"
	"github.com/google/uuid"
	"github.com/resistanceisuseless/autotron/graph"
	"github.com/resistanceisuseless/autotron/internal/config"
	"github.com/resistanceisuseless/autotron/internal/parsers"
	"github.com/resistanceisuseless/autotron/internal/runner"
)

// Engine is the core dispatcher. It queries Neo4j for pending nodes, dispatches
// enricher jobs to a worker pool, persists results, and repeats until
// convergence or budget exhaustion.
type Engine struct {
	graphClient *graph.Client
	runner      *runner.Runner
	scope       *ScopeValidator
	dedup       *DedupTracker
	metrics     *runMetrics
	enrichers   []config.EnricherDef
	cfg         *config.Config
	logger      *slog.Logger
	auditLog    *audit.Logger // optional hash-chained audit logger

	// Per-enricher semaphores keyed by enricher name.
	semaphores map[string]chan struct{}
}

// NewEngine creates a new engine from the loaded configuration.
// The auditLog parameter is optional — pass nil to disable audit logging.
func NewEngine(
	graphClient *graph.Client,
	cfg *config.Config,
	enrichers []config.EnricherDef,
	logger *slog.Logger,
	auditLog *audit.Logger,
) *Engine {
	// Build per-enricher semaphores.
	sems := make(map[string]chan struct{}, len(enrichers))
	for _, e := range enrichers {
		conc := e.Concurrency
		if conc <= 0 {
			conc = 1
		}
		sems[e.Name] = make(chan struct{}, conc)
	}

	return &Engine{
		graphClient: graphClient,
		runner:      runner.NewRunner(logger.With("component", "runner")),
		scope:       NewScopeValidator(cfg),
		dedup:       NewDedupTracker(),
		enrichers:   enrichers,
		cfg:         cfg,
		logger:      logger.With("component", "engine"),
		auditLog:    auditLog,
		semaphores:  sems,
	}
}

// Run executes the enrichment loop. It seeds the graph with the given domains,
// then dispatches enrichers in iterations until no new work is found or the
// budget is exhausted.
func (e *Engine) Run(ctx context.Context, domains []string) (err error) {
	scanRunID := uuid.New().String()
	startedAt := time.Now().UTC()
	target := strings.Join(domains, ",")
	e.metrics = newRunMetrics()

	if _, upsertErr := e.graphClient.UpsertNode(ctx, graph.Node{
		Type:       graph.NodeScanRun,
		PrimaryKey: scanRunID,
		Props: map[string]any{
			"id":           scanRunID,
			"target":       target,
			"domains":      domains,
			"domain_count": len(domains),
			"status":       "running",
			"started_at":   startedAt.Format(time.RFC3339),
		},
	}); upsertErr != nil {
		e.logger.Warn("failed to persist scan run start", "scan_run_id", scanRunID, "error", upsertErr)
	}

	defer func() {
		status := "completed"
		if err != nil {
			if ctx.Err() != nil {
				status = "cancelled"
			} else {
				status = "failed"
			}
		}

		if _, upsertErr := e.graphClient.UpsertNode(context.Background(), graph.Node{
			Type:       graph.NodeScanRun,
			PrimaryKey: scanRunID,
			Props: map[string]any{
				"id":            scanRunID,
				"target":        target,
				"domains":       domains,
				"domain_count":  len(domains),
				"status":        status,
				"started_at":    startedAt.Format(time.RFC3339),
				"completed_at":  time.Now().UTC().Format(time.RFC3339),
				"duration_ms":   time.Since(startedAt).Milliseconds(),
				"error_message": errorString(err),
			},
		}); upsertErr != nil {
			e.logger.Warn("failed to persist scan run completion", "scan_run_id", scanRunID, "error", upsertErr)
		}

		if status == "completed" && strings.TrimSpace(e.cfg.Scan.OutputDir) != "" {
			if writeErr := writeDeltaSummary(e.cfg.Scan.OutputDir, e.metrics.Summary(scanRunID, startedAt)); writeErr != nil {
				e.logger.Warn("failed to write delta summary", "scan_run_id", scanRunID, "error", writeErr)
			}
		}
	}()

	e.logger.Info("starting scan",
		"scan_run_id", scanRunID,
		"domains", domains,
		"max_iterations", e.cfg.Budget.MaxIterations,
	)

	// Seed domains into the graph.
	for _, domain := range domains {
		if err := e.graphClient.SeedDomain(ctx, domain, scanRunID); err != nil {
			return fmt.Errorf("seed domain %q: %w", domain, err)
		}
		e.metrics.AddNode(graph.NodeDomain, domain, true)
		e.logger.Info("seeded domain", "fqdn", domain)
	}

	// Main dispatch loop — use the continuous scheduler.
	sched := newScheduler(e, scanRunID)
	if err := sched.run(ctx); err != nil && err != context.Canceled {
		return fmt.Errorf("scheduler: %w", err)
	}

	e.logger.Info("scan complete", "scan_run_id", scanRunID)
	return nil
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// handleDepthBudgetExceeded logs and records a finding for a node that exceeds
// the discovery depth budget, then marks it enriched.
func (e *Engine) handleDepthBudgetExceeded(ctx context.Context, enricher config.EnricherDef, node graph.Node, depth int, log *slog.Logger) {
	log.Warn("skipping node beyond discovery depth budget",
		"node", node.PrimaryKey,
		"depth", depth,
		"max_depth", e.cfg.Budget.MaxDiscoveryDepth,
	)
	findingID := depthBudgetFindingID(enricher.Name, node.Type, node.PrimaryKey, depth)
	if err := e.graphClient.UpsertFinding(ctx, graph.Finding{
		ID:         findingID,
		Type:       "discovery-depth-budget-exceeded",
		Title:      fmt.Sprintf("Skipped enrichment beyond discovery depth budget: %s", node.PrimaryKey),
		Severity:   "info",
		Confidence: "confirmed",
		Tool:       enricher.Name,
		Evidence: map[string]any{
			"node_type": node.Type,
			"node_key":  node.PrimaryKey,
			"depth":     depth,
			"max_depth": e.cfg.Budget.MaxDiscoveryDepth,
		},
		FirstSeen: time.Now().UTC(),
		LastSeen:  time.Now().UTC(),
	}, node.Type, node.PrimaryKey); err != nil {
		log.Warn("failed to upsert depth budget finding", "node", node.PrimaryKey, "error", err)
	} else {
		e.metrics.AddFinding(findingID, "info")
	}
	if err := e.graphClient.MarkEnriched(ctx, node.Type, node.PrimaryKey, enricher.Name); err != nil {
		log.Warn("failed to mark over-budget node enriched", "node", node.PrimaryKey, "error", err)
	}
}

// dispatchJobWithProduced runs a single enricher against a single node: expand
// templates, execute the tool, parse output, persist results, mark enriched.
// It returns the set of node types that were produced so the scheduler can
// wake downstream enrichers immediately.
func (e *Engine) dispatchJobWithProduced(ctx context.Context, enricher config.EnricherDef, work graph.PendingWork, scanRunID string) (map[graph.NodeType]bool, error) {
	node := work.Node
	start := time.Now()
	log := e.logger.With("enricher", enricher.Name, "node", node.PrimaryKey)
	produced := make(map[graph.NodeType]bool)

	// Look up the parser.
	parser, err := parsers.Get(enricher.Parser)
	if err != nil {
		return nil, fmt.Errorf("get parser: %w", err)
	}

	// Build config values for template expansion.
	configVals := map[string]any{
		"resolvers_file": e.cfg.Scan.ResolversFile,
		"output_dir":     e.cfg.Scan.OutputDir,
	}

	// Expand command arguments.
	tmplData := BuildTemplateData(node, work.EdgeProps, scanRunID, configVals)
	expandedArgs, err := ExpandArgs(enricher.Command.Args, tmplData)
	if err != nil {
		return nil, fmt.Errorf("expand args: %w", err)
	}

	// Expand stdin template if provided.
	expandedStdin, err := ExpandStdin(enricher.Command.Stdin, tmplData)
	if err != nil {
		return nil, fmt.Errorf("expand stdin: %w", err)
	}

	// Execute the tool.
	runCfg := runner.RunConfig{
		Bin:     enricher.Command.Bin,
		Args:    expandedArgs,
		Stdin:   expandedStdin,
		Timeout: enricher.Command.Timeout,
		Retries: enricher.Command.Retries,
	}

	result, err := e.runner.Run(ctx, runCfg)
	if err != nil {
		outcome := classifyRunError(err)
		if outcome == jobOutcomeTransient {
			log.Warn("transient runner failure",
				"error", err,
				"outcome", outcome,
				"duration", time.Since(start),
			)
			if recordErr := e.recordTerminalOutcome(ctx, node, enricher, outcome, err); recordErr != nil {
				return nil, fmt.Errorf("run tool transient: %w; record terminal outcome: %v", err, recordErr)
			}
			return nil, fmt.Errorf("run tool transient: %w", err)
		}

		log.Error("fatal runner failure",
			"error", err,
			"outcome", outcome,
			"duration", time.Since(start),
		)
		if recordErr := e.recordTerminalOutcome(ctx, node, enricher, outcome, err); recordErr != nil {
			return nil, fmt.Errorf("run tool: %w; record terminal outcome: %v", err, recordErr)
		}
		return nil, fmt.Errorf("run tool: %w", err)
	}

	if result.Stdout.Len() == 0 && result.Stderr.Len() == 0 {
		if err := e.graphClient.MarkEnriched(ctx, node.Type, node.PrimaryKey, enricher.Name); err != nil {
			return nil, fmt.Errorf("mark enriched after no-data: %w", err)
		}
		log.Info("job complete", "nodes", 0, "edges", 0, "findings", 0, "duration", time.Since(start), "outcome", jobOutcomeNoData)
		return nil, nil
	}

	// Parse the output.
	parseResult, err := parser.Parse(ctx, node, result.StdoutReader(), result.StderrReader())
	if err != nil {
		outcome := classifyParseError(err)
		log.Warn("parser error — marking enriched to avoid retry loop",
			"error", err,
			"outcome", outcome,
			"duration", time.Since(start),
		)
		if recordErr := e.recordTerminalOutcome(ctx, node, enricher, outcome, err); recordErr != nil {
			return nil, fmt.Errorf("parse: %w; record terminal outcome: %v", err, recordErr)
		}
		return nil, fmt.Errorf("parse: %w", err)
	}

	// Persist results — scope-check each node before upsert.
	triggerInScope := false
	if v, ok := node.Props["in_scope"]; ok {
		if b, ok := v.(bool); ok {
			triggerInScope = b
		}
	}
	if !triggerInScope && node.Type == graph.NodeSubdomain {
		if fqdn, _ := node.Props["fqdn"].(string); fqdn != "" {
			hasAncestor, err := e.graphClient.HasInScopeAncestor(ctx, fqdn)
			if err != nil {
				log.Error("CNAME scope validation failed for trigger node", "fqdn", fqdn, "error", err)
			} else if hasAncestor {
				triggerInScope = true
				log.Debug("trigger inherits scope via CNAME chain", "fqdn", fqdn)
			}
		}
	}

	skippedByDepth := make(map[graph.NodeType]map[string]bool)
	persistedNodes := make(map[graph.NodeType]map[string]bool)

	for _, n := range parseResult.Nodes {
		depth := resolveChildDepth(node, n)
		n.Props["discovery_depth"] = depth
		if exceedsDiscoveryDepth(depth, e.cfg.Budget.MaxDiscoveryDepth) {
			if skippedByDepth[n.Type] == nil {
				skippedByDepth[n.Type] = make(map[string]bool)
			}
			skippedByDepth[n.Type][n.PrimaryKey] = true

			findingID := depthBudgetFindingID(enricher.Name, n.Type, n.PrimaryKey, depth)
			if err := e.graphClient.UpsertFinding(ctx, graph.Finding{
				ID:         findingID,
				Type:       "discovery-depth-budget-exceeded",
				Title:      fmt.Sprintf("Skipped %s beyond discovery depth budget: %s", n.Type, n.PrimaryKey),
				Severity:   "info",
				Confidence: "confirmed",
				Tool:       enricher.Name,
				Evidence: map[string]any{
					"node_type":   n.Type,
					"node_key":    n.PrimaryKey,
					"depth":       depth,
					"max_depth":   e.cfg.Budget.MaxDiscoveryDepth,
					"parent_node": node.PrimaryKey,
				},
				FirstSeen: time.Now().UTC(),
				LastSeen:  time.Now().UTC(),
			}, node.Type, node.PrimaryKey); err != nil {
				log.Error("upsert depth budget finding failed", "node_type", n.Type, "key", n.PrimaryKey, "error", err)
			} else {
				e.metrics.AddFinding(findingID, "info")
			}
			continue
		}

		inScope := e.scope.IsInScopeWithParent(n, triggerInScope)
		if n.Type == graph.NodeSubdomain && inScope {
			n.Props["scope_origin"] = "direct"
		}
		n.Props["in_scope"] = inScope

		if _, err := e.graphClient.UpsertNode(ctx, n); err != nil {
			log.Error("upsert node failed", "node_type", n.Type, "key", n.PrimaryKey, "error", err)
			continue
		}
		produced[n.Type] = true
		if persistedNodes[n.Type] == nil {
			persistedNodes[n.Type] = make(map[string]bool)
		}
		persistedNodes[n.Type][n.PrimaryKey] = true
		if !inScope {
			if host, ok := hostFromNode(n); ok {
				marked, err := e.graphClient.MarkInScopeViaCNAME(ctx, n.Type, n.PrimaryKey, host)
				if err != nil {
					log.Error("CNAME scope validation failed for discovered node", "node_type", n.Type, "key", n.PrimaryKey, "host", host, "error", err)
				} else if marked {
					n.Props["in_scope"] = true
				}
			}
		}
	}

	persistedCNAMEs := make(map[string]bool)
	for _, edge := range parseResult.Edges {
		if skippedByDepth[edge.FromType] != nil && skippedByDepth[edge.FromType][edge.FromKey] {
			continue
		}
		if skippedByDepth[edge.ToType] != nil && skippedByDepth[edge.ToType][edge.ToKey] {
			continue
		}
		if err := e.graphClient.UpsertEdge(ctx, edge); err != nil {
			log.Error("upsert edge failed", "edge_type", edge.Type, "error", err)
			continue
		}
		if edge.Type == graph.RelCNAME && edge.ToType == graph.NodeSubdomain {
			persistedCNAMEs[edge.ToKey] = true
		}
	}

	for fqdn := range persistedCNAMEs {
		marked, err := e.graphClient.MarkInScopeViaCNAME(ctx, graph.NodeSubdomain, fqdn, fqdn)
		if err != nil {
			log.Error("CNAME ancestry lookup failed", "fqdn", fqdn, "error", err)
			continue
		}
		if !marked {
			continue
		}
		for i := range parseResult.Nodes {
			if parseResult.Nodes[i].Type == graph.NodeSubdomain && parseResult.Nodes[i].PrimaryKey == fqdn {
				parseResult.Nodes[i].Props["in_scope"] = true
			}
		}
	}

	for _, n := range parseResult.Nodes {
		if persistedNodes[n.Type] == nil || !persistedNodes[n.Type][n.PrimaryKey] {
			continue
		}
		inScope, _ := n.Props["in_scope"].(bool)
		e.metrics.AddNode(n.Type, n.PrimaryKey, inScope)
		if inScope {
			continue
		}
		findingID := fmt.Sprintf("oos-%s-%s", n.Type, n.PrimaryKey)
		if err := e.graphClient.UpsertFinding(ctx, graph.Finding{
			ID:         findingID,
			Type:       "out-of-scope-asset",
			Title:      fmt.Sprintf("Out-of-scope %s: %s", n.Type, n.PrimaryKey),
			Severity:   "info",
			Confidence: "confirmed",
			Tool:       enricher.Name,
			FirstSeen:  time.Now().UTC(),
			LastSeen:   time.Now().UTC(),
		}, n.Type, n.PrimaryKey); err != nil {
			log.Warn("failed to persist out-of-scope asset finding", "node_type", n.Type, "key", n.PrimaryKey, "error", err)
		} else {
			e.metrics.AddFinding(findingID, "info")
		}
	}

	for _, finding := range parseResult.Findings {
		if err := e.graphClient.UpsertFinding(ctx, finding, node.Type, node.PrimaryKey); err != nil {
			log.Error("upsert finding failed", "finding_type", finding.Type, "error", err)
		} else {
			e.metrics.AddFinding(finding.ID, finding.Severity)
		}
	}

	// Mark the triggering node as enriched by this enricher.
	if err := e.graphClient.MarkEnriched(ctx, node.Type, node.PrimaryKey, enricher.Name); err != nil {
		return produced, fmt.Errorf("mark enriched: %w", err)
	}

	duration := time.Since(start)
	log.Info("job complete",
		"nodes", len(parseResult.Nodes),
		"edges", len(parseResult.Edges),
		"findings", len(parseResult.Findings),
		"duration", duration,
		"outcome", jobOutcomeSuccess,
	)

	// Best-effort audit logging.
	if e.auditLog != nil {
		exitCode := 0
		_ = e.auditLog.Append(ctx, audit.Event{
			Timestamp:  time.Now().UTC(),
			Actor:      "autotron",
			EventType:  "chain_step",
			Tool:       enricher.Name,
			Target:     node.PrimaryKey,
			ArgsHash:   audit.HashArgs(expandedArgs),
			Worker:     "local",
			ExitCode:   &exitCode,
			DurationMs: duration.Milliseconds(),
		})
	}

	return produced, nil
}

func (e *Engine) recordTerminalOutcome(
	ctx context.Context,
	node graph.Node,
	enricher config.EnricherDef,
	outcome jobOutcome,
	cause error,
) error {
	findingID := "job-outcome-" + hashKey(fmt.Sprintf("%s|%s|%s|%s", node.Type, node.PrimaryKey, enricher.Name, outcome))
	if err := e.graphClient.UpsertFinding(ctx, graph.Finding{
		ID:         findingID,
		Type:       "enricher-job-outcome",
		Title:      fmt.Sprintf("%s finished with %s: %s", enricher.Name, outcome, node.PrimaryKey),
		Severity:   "info",
		Confidence: "confirmed",
		Tool:       enricher.Name,
		Evidence: map[string]any{
			"node_type": node.Type,
			"node_key":  node.PrimaryKey,
			"outcome":   outcome,
			"error":     cause.Error(),
		},
		FirstSeen: time.Now().UTC(),
		LastSeen:  time.Now().UTC(),
	}, node.Type, node.PrimaryKey); err != nil {
		return fmt.Errorf("persist %s outcome: %w", outcome, err)
	}
	if err := e.graphClient.MarkEnriched(ctx, node.Type, node.PrimaryKey, enricher.Name); err != nil {
		return fmt.Errorf("mark terminal %s outcome: %w", outcome, err)
	}
	return nil
}

func edgePropsKey(edgeProps map[string]any) string {
	if len(edgeProps) == 0 {
		return ""
	}

	keys := make([]string, 0, len(edgeProps))
	for k := range edgeProps {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, edgeProps[k]))
	}

	return strings.Join(parts, "|")
}
