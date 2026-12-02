// Package autotron executes deterministic tool chains.
// No LLM calls. No agent logic. Pure orchestration over typed steps.
//
// Runner is the primary API. It validates scope, dispatches steps via
// exec.Command, and emits audit events. It is embeddable in zoidberg
// or usable standalone via the autotron CLI.
package autotron

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/pkg/audit"
	pkgscope "github.com/ResistanceIsUseless/zoidberg/pkg/scope"
	"github.com/resistanceisuseless/autotron/graph"
	"github.com/resistanceisuseless/autotron/internal/parsers"
	// Side-effect import: registers every parser at init time so
	// chain steps can reference them by name. Without this the
	// registry is empty and Step.Parser lookups fail with
	// "parser not registered".
	_ "github.com/resistanceisuseless/autotron/internal/parsers/register"
	"golang.org/x/sync/errgroup"
)

// Step is a single tool invocation with typed inputs/outputs.
type Step struct {
	ID               string            `yaml:"id"`
	Tool             string            `yaml:"tool"`              // binary name, or built-in type: "http", "autotron"
	Args             []string          `yaml:"args"`              // command arguments (Go templates expanded)
	InputFrom        string            `yaml:"input_from"`        // previous step ID; stdout piped as stdin
	Parallel         bool              `yaml:"parallel"`          // if true, sibling steps run concurrently
	Timeout          time.Duration     `yaml:"timeout"`           // per-step timeout (default 120s)
	Active           bool              `yaml:"active"`            // requires active scanning permission
	If               string            `yaml:"if"`                // conditional: Go template evaluated as boolean
	Capture          map[string]string `yaml:"capture"`           // regex extraction rules from stdout
	RequiresApproval bool              `yaml:"requires_approval"` // parsed now, enforced in Phase 2c
	// CaptureFindings maps capture-name to a graph.Finding spec. After
	// Capture extracts values, every entry here whose corresponding
	// capture produced a non-empty value (and optionally passed the
	// spec's WhenMatches regex) is upserted as a Finding via the
	// graph client. Lets technique-* chains (which use tool: http
	// and have no parser) feed structured findings into Neo4j so
	// downstream Tier-3 re-evaluation can react to them. See
	// capture_finding.go for the full design rationale.
	CaptureFindings map[string]CaptureFinding `yaml:"capture_findings,omitempty"`
	// Parser is the registered parser name (matches `parser:` in
	// enrichers.yaml — see internal/parsers/register/) that converts
	// this step's stdout into graph nodes/edges/findings. Empty
	// disables persistence for the step. Persistence also requires
	// Runner.Graph to be non-nil; otherwise the parser hint is logged
	// but ignored. The trigger node is the chain's seed target,
	// modeled as a Domain node when target looks like a hostname,
	// otherwise IP/URL/etc. (see runStep).
	Parser string `yaml:"parser"`
}

// Chain is an ordered DAG of Steps.
type Chain struct {
	Name           string            `yaml:"name"`
	Description    string            `yaml:"description"`
	ScopeRequired  bool              `yaml:"scope_required"`
	ActiveRequired bool              `yaml:"active_required"`
	Inputs         map[string]string `yaml:"inputs"` // named parameters (key=name, value=description)
	Steps          []Step            `yaml:"steps"`
}

// ChainData is the template context available to all step args and conditions.
type ChainData struct {
	Target string
	Inputs map[string]string
	Steps  map[string]*StepOutput
}

// StepOutput holds a completed step's stdout and captured fields.
type StepOutput struct {
	Stdout   string
	Captured map[string]string
	ExitCode int
}

// StepResult captures one step's execution output.
type StepResult struct {
	StepID   string
	Tool     string
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Duration time.Duration
	Err      error
	Captured map[string]string // populated from capture rules
	Skipped  bool              // true if skipped by if-clause
}

// Result aggregates all step results from a chain run.
type Result struct {
	Chain   string
	Target  string
	Steps   []StepResult
	Elapsed time.Duration
}

// ApprovalFunc is called before executing a step that requires operator approval.
// It receives the step ID, tool name, expanded args, and target.
// Return nil to approve, or an error to skip the step.
type ApprovalFunc func(ctx context.Context, stepID, tool string, args []string, target string) error

// Runner executes a Chain. Validates scope via zoidberg/pkg/scope.
// Emits audit events via zoidberg/pkg/audit.
type Runner struct {
	Scope      *pkgscope.Scope
	AuditLog   *audit.Logger
	Logger     *slog.Logger
	ApprovalFn ApprovalFunc // called for steps with requires_approval: true
	// Graph is an optional Neo4j client used to persist parsed step
	// output. When nil, steps execute normally but their parsed
	// nodes/edges/findings are dropped on the floor — useful for
	// dry-runs and CLI invocations without a graph backend. When
	// non-nil, every step with a Parser field set has its stdout/
	// stderr fed through the named parser and the resulting graph
	// mutations are upserted before the next step runs. ScanRunID
	// (below) tags every node so chains can be correlated.
	Graph *graph.Client
	// ScanRunID is the value written to ScanRunID property on every
	// node/finding produced by this run. When empty, RunSimple
	// generates one (chain name + nanosecond timestamp). Set
	// explicitly when zoidberg's session ID should be reused so
	// chain output joins to the session row.
	ScanRunID string
}

// RunSimple executes a chain with no named inputs (Phase 1 API).
func (r *Runner) RunSimple(ctx context.Context, c Chain, target string) (Result, error) {
	return r.Run(ctx, c, target, nil)
}

// Run executes a chain against a target with optional named inputs.
// Each step is validated against scope before execution. Results from
// earlier steps can be piped to later steps via InputFrom. Steps with
// If conditions are evaluated and skipped when false. Capture rules
// extract structured data from stdout for use in later step templates.
func (r *Runner) Run(ctx context.Context, c Chain, target string, inputs map[string]string) (Result, error) {
	start := time.Now()
	result := Result{Chain: c.Name, Target: target}
	log := r.logger()

	if c.ScopeRequired || c.ActiveRequired {
		if r.Scope == nil {
			return result, fmt.Errorf("chain %q requires scope validation but no scope is configured", c.Name)
		}
		if c.ActiveRequired {
			if err := r.Scope.RequiresActive(ctx, target); err != nil {
				return result, fmt.Errorf("scope check failed: %w", err)
			}
		} else {
			if err := r.Scope.ValidateTarget(ctx, target); err != nil {
				return result, fmt.Errorf("scope check failed: %w", err)
			}
		}
	}
	for _, step := range c.Steps {
		if step.Active && r.Scope == nil {
			return result, fmt.Errorf("active step %q requires scope validation but no scope is configured", stepIDOrDefault(step, indexOf(step, c.Steps)))
		}
		if step.RequiresApproval && r.ApprovalFn == nil {
			return result, fmt.Errorf("step %q requires approval but no approval handler is configured", stepIDOrDefault(step, indexOf(step, c.Steps)))
		}
	}

	// Initialize template context.
	chainData := &ChainData{
		Target: target,
		Inputs: inputs,
		Steps:  make(map[string]*StepOutput),
	}
	if chainData.Inputs == nil {
		chainData.Inputs = make(map[string]string)
	}

	// Index step results for InputFrom piping (raw bytes).
	stepOutputs := make(map[string][]byte)

	// Group steps into batches.
	batches := groupParallelBatches(c.Steps)

	for _, batch := range batches {
		if err := ctx.Err(); err != nil {
			return result, err
		}

		if len(batch) == 1 {
			step := batch[0]
			stepID := stepIDOrDefault(step, indexOf(step, c.Steps))

			// Evaluate if-clause.
			if step.If != "" {
				val := expandTemplate(step.If, chainData)
				if isTemplateFalsy(val) {
					log.Info("step skipped by condition", "step", stepID, "if", step.If)
					result.Steps = append(result.Steps, StepResult{StepID: stepID, Tool: step.Tool, Skipped: true})
					continue
				}
			}

			if step.Active && r.Scope != nil {
				if err := r.Scope.RequiresActive(ctx, target); err != nil {
					log.Warn("skipping active step — scope denied",
						"step", stepID, "tool", step.Tool, "error", err)
					continue
				}
			}

			// Approval gate.
			if step.RequiresApproval && r.ApprovalFn != nil {
				expandedArgs := make([]string, len(step.Args))
				for i, arg := range step.Args {
					expandedArgs[i] = expandTemplate(arg, chainData)
				}
				if err := r.ApprovalFn(ctx, stepID, step.Tool, expandedArgs, target); err != nil {
					log.Warn("step denied by approval gate",
						"step", stepID, "tool", step.Tool, "error", err)
					result.Steps = append(result.Steps, StepResult{StepID: stepID, Tool: step.Tool, Skipped: true})
					continue
				}
			}

			sr := r.runStep(ctx, step, stepID, target, stepOutputs, chainData)
			result.Steps = append(result.Steps, sr)

			if sr.Err != nil {
				log.Error("step failed", "step", stepID, "tool", step.Tool, "error", sr.Err)
				return result, fmt.Errorf("step %s failed: %w", stepID, sr.Err)
			}

			stepOutputs[stepID] = sr.Stdout
			log.Info("step complete",
				"step", stepID, "tool", step.Tool,
				"exit_code", sr.ExitCode, "duration", sr.Duration,
				"bytes_out", len(sr.Stdout),
				"bytes_err", len(sr.Stderr),
			)
			// When stdout is empty but the step ran for a meaningful
			// duration, surface the tail of stderr so operators can
			// see WHY nothing was written (template misses, deadline
			// kill, auth failures, etc.). Capped at 2KB so a chatty
			// tool can't flood logs.
			if len(sr.Stdout) == 0 && len(sr.Stderr) > 0 && sr.Duration > 5*time.Second {
				tail := sr.Stderr
				if len(tail) > 2048 {
					tail = tail[len(tail)-2048:]
				}
				log.Info("step stderr tail (stdout was empty)",
					"step", stepID, "tool", step.Tool,
					"stderr_tail", string(tail))
			}
		} else {
			// Parallel batch — fan out with errgroup.
			g, gctx := errgroup.WithContext(ctx)
			var mu sync.Mutex
			batchResults := make([]StepResult, len(batch))

			for j, step := range batch {
				stepID := stepIDOrDefault(step, indexOf(step, c.Steps))

				if step.Active && r.Scope != nil {
					if err := r.Scope.RequiresActive(ctx, target); err != nil {
						log.Warn("skipping active step — scope denied",
							"step", stepID, "tool", step.Tool, "error", err)
						batchResults[j] = StepResult{StepID: stepID, Tool: step.Tool}
						continue
					}
				}

				// Approval gate (checked sequentially before parallel fan-out).
				if step.RequiresApproval && r.ApprovalFn != nil {
					expandedArgs := make([]string, len(step.Args))
					for i, arg := range step.Args {
						expandedArgs[i] = expandTemplate(arg, chainData)
					}
					if err := r.ApprovalFn(ctx, stepID, step.Tool, expandedArgs, target); err != nil {
						log.Warn("step denied by approval gate",
							"step", stepID, "tool", step.Tool, "error", err)
						batchResults[j] = StepResult{StepID: stepID, Tool: step.Tool, Skipped: true}
						continue
					}
				}

				g.Go(func() error {
					sr := r.runStep(gctx, step, stepID, target, stepOutputs, chainData)
					batchResults[j] = sr
					if sr.Err != nil {
						return fmt.Errorf("step %s failed: %w", stepID, sr.Err)
					}
					mu.Lock()
					stepOutputs[stepID] = sr.Stdout
					mu.Unlock()
					log.Info("step complete",
						"step", stepID, "tool", step.Tool,
						"exit_code", sr.ExitCode, "duration", sr.Duration,
						"bytes_out", len(sr.Stdout),
						"bytes_err", len(sr.Stderr),
					)
					if len(sr.Stdout) == 0 && len(sr.Stderr) > 0 && sr.Duration > 5*time.Second {
						tail := sr.Stderr
						if len(tail) > 2048 {
							tail = tail[len(tail)-2048:]
						}
						log.Info("step stderr tail (stdout was empty)",
							"step", stepID, "tool", step.Tool,
							"stderr_tail", string(tail))
					}
					return nil
				})
			}

			if err := g.Wait(); err != nil {
				result.Steps = append(result.Steps, batchResults...)
				return result, err
			}
			result.Steps = append(result.Steps, batchResults...)
		}
	}

	result.Elapsed = time.Since(start)
	return result, nil
}

// groupParallelBatches splits steps into batches. Consecutive steps with
// Parallel: true form a single batch. Sequential steps are batches of one.
func groupParallelBatches(steps []Step) [][]Step {
	var batches [][]Step
	var cur []Step

	for _, s := range steps {
		if s.Parallel {
			cur = append(cur, s)
		} else {
			if len(cur) > 0 {
				batches = append(batches, cur)
				cur = nil
			}
			batches = append(batches, []Step{s})
		}
	}
	if len(cur) > 0 {
		batches = append(batches, cur)
	}
	return batches
}

func stepIDOrDefault(s Step, idx int) string {
	if s.ID != "" {
		return s.ID
	}
	return fmt.Sprintf("step-%d", idx)
}

func indexOf(s Step, steps []Step) int {
	for i := range steps {
		if steps[i].ID == s.ID && steps[i].Tool == s.Tool {
			return i
		}
	}
	return 0
}

func (r *Runner) runStep(ctx context.Context, step Step, stepID, target string, outputs map[string][]byte, chainData *ChainData) StepResult {
	sr := StepResult{StepID: stepID, Tool: step.Tool}
	start := time.Now()

	timeout := step.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}

	stepCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Expand args via Go templates (falls back to literal on error).
	expandedArgs := make([]string, len(step.Args))
	for i, arg := range step.Args {
		expandedArgs[i] = expandTemplate(arg, chainData)
	}

	// Resolve stdin from previous step. Declared as io.Reader (not
	// *bytes.Reader) so that the absence of an InputFrom mapping
	// produces a true nil interface rather than an interface wrapping
	// a typed-nil *bytes.Reader. The latter passes `if stdin != nil`
	// in dispatchExec and ends up as cmd.Stdin, where exec.Cmd's
	// stdin-copy goroutine panics calling WriteTo on the nil pointer.
	var stdin io.Reader
	if step.InputFrom != "" {
		if prev, ok := outputs[step.InputFrom]; ok {
			// Empty-input guard: if the upstream step produced
			// zero bytes (because it crashed, was killed pre-
			// flush, or genuinely had no work), running this
			// step with empty stdin produces a silent zero-
			// host no-op that looks identical to success in
			// the log — exactly the failure mode that hit the
			// cbord.com run when katana SIGSEGV'd: both
			// downstream nuclei steps "completed" in 6-15s
			// scanning 0 hosts.
			//
			// Skipping is safer than running: we emit a clear
			// failure that the dispatcher and any operator
			// log scraper can see, instead of a green-light
			// completion that hides the upstream failure.
			if len(prev) == 0 {
				sr.Duration = time.Since(start)
				sr.ExitCode = -1
				sr.Err = fmt.Errorf("upstream %q produced zero bytes — skipping to avoid silent no-op", step.InputFrom)
				sr.Stderr = []byte(fmt.Sprintf("[autotron] step %q: %s\n", step.ID, sr.Err))
				return sr
			}
			stdin = bytes.NewReader(prev)
		}
	}

	// Dispatch based on step type.
	var stdoutB, stderrB []byte
	var exitCode int
	var runErr error

	switch step.Tool {
	case "http", "autotron", "browser", "mcp":
		stdoutB, stderrB, exitCode, runErr = stepDispatcher(stepCtx, step, expandedArgs, stdin)
	default:
		stdoutB, stderrB, exitCode, runErr = dispatchExec(stepCtx, step.Tool, expandedArgs, stdin)
	}

	sr.Duration = time.Since(start)
	sr.Stdout = stdoutB
	sr.Stderr = stderrB
	sr.ExitCode = exitCode
	sr.Err = runErr

	// Surface step-context timeout explicitly. Without this annotation
	// a timed-out exec just shows up as `exit=-1` plus whatever partial
	// stderr the tool flushed before SIGKILL — leaves operators
	// guessing whether the tool crashed, was misconfigured, or simply
	// ran out of clock. Appending a marker line keeps the audit log,
	// the LLM summarizer, and the markdown formatter all telling the
	// same story.
	//
	// Only annotate when the step's own deadline fired (DeadlineExceeded
	// on stepCtx) — parent-cancellation propagated from the chain ctx
	// is reported elsewhere and we don't want to double-blame the step
	// for an upstream cancel.
	if stepCtx.Err() == context.DeadlineExceeded {
		marker := []byte(fmt.Sprintf("\n[autotron] step timeout (%s) exceeded — process killed; output above is partial\n", step.Timeout))
		sr.Stderr = append(sr.Stderr, marker...)
	}

	// Capture extraction: apply regex patterns to stdout.
	if len(step.Capture) > 0 {
		sr.Captured = make(map[string]string)
		out := string(sr.Stdout)
		for name, pattern := range step.Capture {
			re, err := regexp.Compile(pattern)
			if err != nil {
				continue
			}
			if m := re.FindStringSubmatch(out); len(m) > 1 {
				sr.Captured[name] = m[1]
			} else if len(m) == 1 {
				sr.Captured[name] = m[0]
			}
		}
	}

	// Populate chainData for downstream templates.
	so := &StepOutput{
		Stdout:   string(sr.Stdout),
		ExitCode: sr.ExitCode,
	}
	if sr.Captured != nil {
		so.Captured = sr.Captured
	} else {
		so.Captured = make(map[string]string)
	}
	chainData.Steps[stepID] = so

	// Persist parser output to Neo4j when wired. Best-effort: parse
	// errors and graph errors are logged at warn but don't fail the
	// step (the chain output is still useful, the user just won't be
	// able to query it via graph). Skipped when:
	//   - step.Parser is empty (the chain didn't ask to persist)
	//   - r.Graph is nil (no Neo4j configured)
	//   - the step exited non-zero AND produced no stdout (nothing
	//     useful to parse — preserve stderr for the operator instead)
	if step.Parser != "" && r.Graph != nil && (sr.ExitCode == 0 || len(sr.Stdout) > 0) {
		r.persistStepOutput(ctx, step, sr, target)
	}

	// Capture-derived findings: chains with `capture_findings:` get
	// Finding nodes upserted directly from regex captures, even when
	// the step has no parser. This is the only persistence path for
	// technique-* chains using tool: http — see capture_finding.go
	// for the design and the Tier-3 re-evaluation motivation. Same
	// fail-open posture as the parser path; uses a detached ctx
	// internally to avoid the parallel-errgroup cancel trap.
	if len(step.CaptureFindings) > 0 && r.Graph != nil {
		cfCtx, cfCancel := context.WithTimeout(context.Background(), 60*time.Second)
		r.emitCaptureFindings(cfCtx, step, sr, target)
		cfCancel()
	}

	// Best-effort audit logging.
	if r.AuditLog != nil {
		exitCode := sr.ExitCode
		_ = r.AuditLog.Append(ctx, audit.Event{
			Timestamp:  time.Now().UTC(),
			Actor:      "autotron",
			EventType:  "chain_step",
			Tool:       step.Tool,
			Target:     target,
			ArgsHash:   audit.HashArgs(expandedArgs),
			Worker:     "local",
			ExitCode:   &exitCode,
			DurationMs: sr.Duration.Milliseconds(),
			BytesOut:   int64(len(sr.Stdout)),
		})
	}

	return sr
}

func (r *Runner) logger() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.Default()
}

// expandTemplate evaluates s as a Go text/template with chainData as context.
// Backward compat: bare {{target}} is rewritten to {{ .Target }} before evaluation.
func expandTemplate(s string, data *ChainData) string {
	// Rewrite legacy {{target}} → {{ .Target }} for backward compat.
	s = strings.ReplaceAll(s, "{{target}}", "{{ .Target }}")

	t, err := template.New("").Parse(s)
	if err != nil {
		return s // return literal on parse error
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return s
	}
	return buf.String()
}

// isTemplateFalsy returns true if the evaluated template result means "skip".
func isTemplateFalsy(s string) bool {
	s = strings.TrimSpace(s)
	return s == "" || s == "false" || s == "0" || s == "<no value>"
}

// errorAs is a thin wrapper to avoid import-cycle issues with errors.As in
// generic form — Go 1.24 still needs the concrete type assertion pattern.
func errorAs(err error, target **exec.ExitError) bool {
	if e, ok := err.(*exec.ExitError); ok {
		*target = e
		return true
	}
	return false
}

// persistStepOutput runs the step's stdout/stderr through the named
// parser and upserts the resulting nodes/edges/findings into Neo4j.
// All errors are logged at warn and swallowed — chain progress must
// not block on Neo4j hiccups, and the markdown report still has the
// raw output for the operator. Called only when r.Graph != nil and
// step.Parser != "" (see runStep).
//
// The trigger node represents the chain's seed target. Heuristic:
// any string that looks like a hostname is modeled as Domain;
// IP/URL/etc. fall through as Domain too because all chain seeds in
// practice are domains today. When/if chains seed on URLs or IPs,
// extend with type detection.
func (r *Runner) persistStepOutput(ctx context.Context, step Step, sr StepResult, target string) {
	log := r.logger().With("step", step.ID, "tool", step.Tool, "parser", step.Parser)

	// Detach from the caller's ctx. Persist runs after the step's
	// process has already exited and its stdout is fully captured —
	// it must not be aborted by a sibling parallel step's failure
	// (errgroup cancels the shared ctx) or by the chain ctx winding
	// down. Symptom of the old behavior: hundreds of
	// "ConnectivityError: dial tcp: lookup localhost: operation was
	// canceled" warns when one parallel step finished slightly
	// before another with sr.Err != nil — the surviving step's
	// in-flight Neo4j upserts all died mid-batch. We use a fresh
	// background ctx with a generous deadline (a 500-node batch
	// against local Neo4j completes in <2s; 60s is overkill but
	// cheap insurance against transient Bolt blips).
	persistCtx, persistCancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer persistCancel()
	_ = ctx // intentionally retained in signature for future audit/log correlation
	ctx = persistCtx

	parser, err := parsers.Get(step.Parser)
	if err != nil {
		log.Warn("persist: parser lookup failed; skipping", "error", err)
		return
	}

	trigger := graph.Node{
		Type:       graph.NodeDomain,
		PrimaryKey: strings.ToLower(strings.TrimSpace(target)),
		Props: map[string]any{
			"fqdn":        strings.ToLower(strings.TrimSpace(target)),
			"scan_run_id": r.ScanRunID,
		},
	}

	result, err := parser.Parse(ctx, trigger,
		bytes.NewReader(sr.Stdout), bytes.NewReader(sr.Stderr))
	if err != nil {
		log.Warn("persist: parse failed; skipping persist for this step",
			"error", err, "stdout_bytes", len(sr.Stdout))
		return
	}

	// Tag everything with ScanRunID so chain output is correlatable.
	for i := range result.Nodes {
		if result.Nodes[i].Props == nil {
			result.Nodes[i].Props = map[string]any{}
		}
		if r.ScanRunID != "" {
			result.Nodes[i].Props["scan_run_id"] = r.ScanRunID
		}
	}

	var nodeErrs, edgeErrs, findingErrs int
	for _, n := range result.Nodes {
		if _, err := r.Graph.UpsertNode(ctx, n); err != nil {
			nodeErrs++
			log.Warn("persist: UpsertNode failed",
				"node_type", n.Type, "key", n.PrimaryKey, "error", err)
		}
	}
	for _, e := range result.Edges {
		if err := r.Graph.UpsertEdge(ctx, e); err != nil {
			edgeErrs++
			log.Warn("persist: UpsertEdge failed",
				"edge", e.Type, "from", e.FromKey, "to", e.ToKey, "error", err)
		}
	}
	for _, f := range result.Findings {
		// Findings need a parent node. When the parser doesn't supply
		// one (chain-mode parsers don't always), root at the trigger
		// Domain so the finding is reachable from the seed.
		if err := r.Graph.UpsertFinding(ctx, f, trigger.Type, trigger.PrimaryKey); err != nil {
			findingErrs++
			log.Warn("persist: UpsertFinding failed",
				"finding", f.ID, "type", f.Type, "error", err)
		}
	}

	log.Info("persist: step output written to graph",
		"nodes", len(result.Nodes), "node_errs", nodeErrs,
		"edges", len(result.Edges), "edge_errs", edgeErrs,
		"findings", len(result.Findings), "finding_errs", findingErrs)
}
