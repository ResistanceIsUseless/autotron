// capture_finding.go — emit graph.Findings from regex captures.
//
// Background: technique-* chains (technique-saml-recon, technique-saml,
// technique-jwt, etc.) use `tool: http` with `capture:` regexes to
// extract high-signal config bits — SAML signing algorithm, IdP
// version, ECP-binding presence, JWT alg header, etc. The Runner
// already extracts these into StepResult.Captured and surfaces them
// in the markdown report, but it has no path to persist them as
// graph.Finding nodes. The Tier-2 → Tier-3 dispatcher loop reads
// graph signals to decide what to do next; with technique-* output
// invisible to the graph, Tier-3 has nothing new to react to.
//
// This file is the missing path. It runs after capture extraction
// and before persistStepOutput: for every entry in Step.CaptureFindings
// whose corresponding Step.Capture matched a non-empty value, it
// constructs a graph.Finding and upserts it via the same client the
// parser path uses.
//
// What this is NOT: a generic "every capture becomes a finding"
// mechanism. Captures like sso_redirect_status (always populated
// with "200" or "302") are pure recon facts, not findings — making
// every one a Finding would flood the graph with noise. The opt-in
// design (chain author declares which captures are finding-worthy)
// keeps signal density high.
//
// Severity: required in the spec. Defaulting it would invite
// chain authors to omit it and accumulate medium-severity findings
// from low-value captures. Make the author state intent.
//
// Determinism: Finding.ID is sha256(target||step.id||capture||value)
// truncated to 16 hex chars. Re-runs produce identical IDs so the
// graph dedups via UpsertFinding's MERGE semantics — no duplicate
// Finding nodes after N runs of the same chain against the same
// target.

package autotron

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"text/template"
	"time"

	"github.com/resistanceisuseless/autotron/graph"
)

// CaptureFinding declares how to convert a named regex capture into
// a graph.Finding when the capture value is non-empty (and optionally
// matches WhenMatches).
//
// Fields:
//
//   Type:        finding type discriminator (e.g. "saml-weak-signing").
//                Required. Used as the Type field on graph.Finding and
//                as part of the deterministic ID input — changing the
//                type for an existing capture in a chain WILL produce
//                a new Finding node on next run rather than updating
//                the old one. That's the right behaviour because a
//                different type indicates a different semantic
//                vulnerability class.
//
//   Severity:    one of info|low|medium|high|critical. Required —
//                no default. Forcing an explicit value keeps chain
//                authors honest about why a capture is finding-
//                worthy.
//
//   Title:       human-readable title, supports a tiny template
//                vocabulary:
//                  {{ .Value }}    — the captured string
//                  {{ .Target }}   — the chain target
//                  {{ .Capture }}  — the capture name
//                Empty falls back to "<Type>: <Value>".
//
//   Confidence:  tentative|firm|confirmed. Optional, defaults to
//                "tentative" because regex captures are pattern-
//                matched heuristics, not validated exploits — a
//                downstream validate-* chain should upgrade
//                Confidence when it independently confirms.
//
//   WhenMatches: optional regex evaluated against the captured
//                VALUE. When set, the finding is only emitted if
//                the value matches. Lets a single capture (e.g.
//                sig_alg, always populated) emit a finding only
//                when the value indicates a weakness (sha1|md5).
//                Empty disables the filter — every non-empty
//                capture produces a finding.
//
//   CWE:         optional CWE identifier list (e.g. ["CWE-326"]).
//                Persisted on the Finding for downstream reporting.
type CaptureFinding struct {
	Type        string   `yaml:"type"`
	Severity    string   `yaml:"severity"`
	Title       string   `yaml:"title,omitempty"`
	Confidence  string   `yaml:"confidence,omitempty"`
	WhenMatches string   `yaml:"when_matches,omitempty"`
	CWE         []string `yaml:"cwe,omitempty"`
}

// emitCaptureFindings walks Step.CaptureFindings and upserts a
// graph.Finding for every entry whose corresponding capture
// produced a value (and optionally passed WhenMatches). All
// errors are logged at warn and swallowed — same fail-open posture
// as persistStepOutput; chain progress and Tier-1/2 dispatch must
// not depend on Neo4j availability.
//
// Called only when Step.CaptureFindings is non-empty AND r.Graph
// is non-nil; both checked at the call site (runStep) to avoid
// per-step overhead when neither condition holds. The persist ctx
// is detached upstream — see persistStepOutput's rationale.
func (r *Runner) emitCaptureFindings(ctx context.Context, step Step, sr StepResult, target string) {
	log := r.logger().With("step", step.ID, "tool", step.Tool)
	if r.Graph == nil || len(step.CaptureFindings) == 0 {
		return
	}

	decisions := planCaptureFindings(step, sr.Captured, target, r.ScanRunID, log)

	trigger := graph.Node{
		Type:       graph.NodeDomain,
		PrimaryKey: strings.ToLower(strings.TrimSpace(target)),
	}

	emitted, errs := 0, 0
	for _, d := range decisions {
		if err := r.Graph.UpsertFinding(ctx, d.Finding, trigger.Type, trigger.PrimaryKey); err != nil {
			errs++
			log.Warn("capture_finding: upsert failed",
				"capture", d.Capture, "type", d.Finding.Type, "error", err)
			continue
		}
		emitted++
	}

	if emitted > 0 || errs > 0 {
		log.Info("capture_finding: emitted",
			"emitted", emitted, "errs", errs,
			"specs", len(step.CaptureFindings))
	}
}

// captureFindingDecision pairs the capture name with the Finding
// the planner produced for it. Returned as a slice (not a map)
// from planCaptureFindings so tests can assert on ordering and
// count regardless of Go's map iteration randomness.
type captureFindingDecision struct {
	Capture string
	Finding graph.Finding
}

// planCaptureFindings is the pure decision layer: given a step,
// the captured values, and the engagement context, decide which
// findings to emit and what each one looks like. Returns the
// findings in deterministic order (sorted by capture name) so
// tests and downstream consumers see stable output.
//
// Why this is its own function: graph.Client is a concrete
// Neo4j-bound type with no in-memory test double; extracting the
// decision logic lets us cover the spec-validation,
// WhenMatches filtering, title rendering, and ID determinism
// without spinning up a Bolt connection. emitCaptureFindings is
// then a thin "for each decision: upsert" loop that needs only a
// connectivity smoke test against real Neo4j.
//
// logger may be nil — in that case warnings about malformed specs
// are swallowed. Production callers always pass a real logger;
// tests that want to assert on warnings pass a capturing logger.
func planCaptureFindings(step Step, captured map[string]string, target, scanRunID string, logger interface {
	Warn(msg string, args ...any)
}) []captureFindingDecision {
	if len(step.CaptureFindings) == 0 || captured == nil {
		return nil
	}

	now := time.Now().UTC()

	// Iterate in sorted key order so output is deterministic for
	// tests and downstream dedup. Go's map iteration is
	// intentionally randomized; relying on insertion order here
	// would produce flaky tests.
	names := make([]string, 0, len(step.CaptureFindings))
	for name := range step.CaptureFindings {
		names = append(names, name)
	}
	sortStrings(names)

	out := make([]captureFindingDecision, 0, len(names))
	for _, name := range names {
		spec := step.CaptureFindings[name]
		value := strings.TrimSpace(captured[name])
		if value == "" {
			// Capture didn't fire — the chain template just didn't
			// see the pattern. Not a finding, not an error.
			continue
		}
		if spec.Type == "" || spec.Severity == "" {
			warnf(logger, "capture_finding: skipping incomplete spec",
				"capture", name, "type_empty", spec.Type == "",
				"severity_empty", spec.Severity == "")
			continue
		}

		// WhenMatches filter — let a single capture emit a
		// finding only on a weakness-indicating subset of values.
		if spec.WhenMatches != "" {
			re, err := regexp.Compile(spec.WhenMatches)
			if err != nil {
				warnf(logger, "capture_finding: bad when_matches regex; skipping",
					"capture", name, "pattern", spec.WhenMatches, "error", err)
				continue
			}
			if !re.MatchString(value) {
				continue
			}
		}

		title := renderCaptureFindingTitle(spec.Title, name, value, target, spec.Type)
		confidence := spec.Confidence
		if confidence == "" {
			confidence = "tentative"
		}

		out = append(out, captureFindingDecision{
			Capture: name,
			Finding: graph.Finding{
				ID:         captureFindingID(target, step.ID, name, value),
				Type:       spec.Type,
				Title:      title,
				Severity:   spec.Severity,
				Confidence: confidence,
				Tool:       step.Tool,
				CWE:        spec.CWE,
				Evidence: map[string]any{
					"capture": name,
					"value":   value,
					"step_id": step.ID,
					"chain":   scanRunID,
					"source":  "capture_findings",
				},
				FirstSeen: now,
				LastSeen:  now,
			},
		})
	}
	return out
}

// warnf bridges to whatever logger interface the caller passed.
// Nil logger silently swallows — tests that don't care about
// warnings just pass nil.
func warnf(logger interface {
	Warn(msg string, args ...any)
}, msg string, args ...any) {
	if logger == nil {
		return
	}
	logger.Warn(msg, args...)
}

// sortStrings is a tiny shim — pulling sort just for one call
// site felt heavy when this file imports nothing from sort yet.
// Stable, in-place insertion sort suffices for the small
// (typically <10) capture-findings count per step.
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
}

// captureFindingID produces a stable, opaque ID derived from the
// identifying inputs. We hash rather than concatenate so the ID
// stays a fixed length regardless of value size (URLs, XML
// fragments, etc. can be long) and looks like other system-
// generated IDs. 16 hex chars = 64 bits — plenty of entropy for
// per-target dedup; collisions across distinct targets are not a
// correctness issue because the Finding's evidence map carries the
// raw value.
func captureFindingID(target, stepID, capture, value string) string {
	h := sha256.New()
	h.Write([]byte(strings.ToLower(strings.TrimSpace(target))))
	h.Write([]byte{0})
	h.Write([]byte(stepID))
	h.Write([]byte{0})
	h.Write([]byte(capture))
	h.Write([]byte{0})
	h.Write([]byte(value))
	return "capfind-" + hex.EncodeToString(h.Sum(nil))[:16]
}

// renderCaptureFindingTitle expands the spec's title template
// against a tiny, fixed variable vocabulary. We deliberately do
// not pass arbitrary chain data through — title rendering happens
// outside chain template scope (after step execution, in the
// persist path) and we want a predictable, side-effect-free
// expansion.
//
// On template parse/exec error we fall back to a safe synthesized
// title so a malformed title field never silently drops the
// finding — the operator still sees the capture, just with a less
// pretty title.
func renderCaptureFindingTitle(tmpl, capture, value, target, ftype string) string {
	fallback := fmt.Sprintf("%s: %s", ftype, value)
	if tmpl == "" {
		return fallback
	}
	t, err := template.New("cap").Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return fallback
	}
	var sb strings.Builder
	err = t.Execute(&sb, map[string]string{
		"Value":   value,
		"Target":  target,
		"Capture": capture,
	})
	if err != nil {
		return fallback
	}
	out := strings.TrimSpace(sb.String())
	if out == "" {
		return fallback
	}
	return out
}
