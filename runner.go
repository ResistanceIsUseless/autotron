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
	"log/slog"
	"os/exec"
	"strings"
	"time"

	"github.com/ResistanceIsUseless/zoidberg/pkg/audit"
	pkgscope "github.com/ResistanceIsUseless/zoidberg/pkg/scope"
)

// Step is a single tool invocation with typed inputs/outputs.
type Step struct {
	ID        string         `yaml:"id"`
	Tool      string         `yaml:"tool"`      // binary name; must be on PATH
	Args      []string       `yaml:"args"`      // command arguments (Go templates expanded)
	InputFrom string         `yaml:"input_from"` // previous step ID; stdout piped as stdin
	Parallel  bool           `yaml:"parallel"`  // if true, sibling steps run concurrently
	Timeout   time.Duration  `yaml:"timeout"`   // per-step timeout (default 120s)
	Active    bool           `yaml:"active"`    // requires active scanning permission
}

// Chain is an ordered DAG of Steps.
type Chain struct {
	Name           string `yaml:"name"`
	Description    string `yaml:"description"`
	ScopeRequired  bool   `yaml:"scope_required"`
	ActiveRequired bool   `yaml:"active_required"`
	Steps          []Step `yaml:"steps"`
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
}

// Result aggregates all step results from a chain run.
type Result struct {
	Chain   string
	Target  string
	Steps   []StepResult
	Elapsed time.Duration
}

// Runner executes a Chain. Validates scope via zoidberg/pkg/scope.
// Emits audit events via zoidberg/pkg/audit.
type Runner struct {
	Scope    *pkgscope.Scope
	AuditLog *audit.Logger
	Logger   *slog.Logger
}

// Run executes a chain against a target. Each step is validated against
// scope before execution. Results from earlier steps can be piped to
// later steps via InputFrom.
func (r *Runner) Run(ctx context.Context, c Chain, target string) (Result, error) {
	start := time.Now()
	result := Result{Chain: c.Name, Target: target}
	log := r.logger()

	// Validate scope if required.
	if c.ScopeRequired && r.Scope != nil {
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

	// Index step results for InputFrom piping.
	stepOutputs := make(map[string][]byte)

	for i, step := range c.Steps {
		if err := ctx.Err(); err != nil {
			return result, err
		}

		// Per-step scope check for active tools.
		if step.Active && r.Scope != nil {
			if err := r.Scope.RequiresActive(ctx, target); err != nil {
				log.Warn("skipping active step — scope denied",
					"step", step.ID, "tool", step.Tool, "error", err)
				continue
			}
		}

		stepID := step.ID
		if stepID == "" {
			stepID = fmt.Sprintf("step-%d", i)
		}

		sr := r.runStep(ctx, step, stepID, target, stepOutputs)
		result.Steps = append(result.Steps, sr)

		if sr.Err != nil {
			log.Error("step failed", "step", stepID, "tool", step.Tool, "error", sr.Err)
			return result, fmt.Errorf("step %s failed: %w", stepID, sr.Err)
		}

		stepOutputs[stepID] = sr.Stdout
		log.Info("step complete",
			"step", stepID,
			"tool", step.Tool,
			"exit_code", sr.ExitCode,
			"duration", sr.Duration,
			"bytes_out", len(sr.Stdout),
		)
	}

	result.Elapsed = time.Since(start)
	return result, nil
}

func (r *Runner) runStep(ctx context.Context, step Step, stepID, target string, outputs map[string][]byte) StepResult {
	sr := StepResult{StepID: stepID, Tool: step.Tool}
	start := time.Now()

	timeout := step.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}

	stepCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Expand {{target}} in args.
	expandedArgs := make([]string, len(step.Args))
	for i, arg := range step.Args {
		expandedArgs[i] = strings.ReplaceAll(arg, "{{target}}", target)
	}

	cmd := exec.CommandContext(stepCtx, step.Tool, expandedArgs...)

	// Pipe stdin from previous step if configured.
	if step.InputFrom != "" {
		if prev, ok := outputs[step.InputFrom]; ok {
			cmd.Stdin = bytes.NewReader(prev)
		}
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	sr.Duration = time.Since(start)
	sr.Stdout = stdout.Bytes()
	sr.Stderr = stderr.Bytes()

	if err != nil {
		var exitErr *exec.ExitError
		if ok := errorAs(err, &exitErr); ok {
			sr.ExitCode = exitErr.ExitCode()
			// Non-zero exit is not always fatal — tool ran but found nothing.
			sr.Err = nil
		} else {
			sr.ExitCode = -1
			sr.Err = err
		}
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

// errorAs is a thin wrapper to avoid import-cycle issues with errors.As in
// generic form — Go 1.24 still needs the concrete type assertion pattern.
func errorAs(err error, target **exec.ExitError) bool {
	if e, ok := err.(*exec.ExitError); ok {
		*target = e
		return true
	}
	return false
}
