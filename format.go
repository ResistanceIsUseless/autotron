package autotron

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"strings"
)

// FormatJSONL writes one JSON line per StepResult.
func FormatJSONL(w io.Writer, r Result) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, sr := range r.Steps {
		entry := map[string]any{
			"chain":     r.Chain,
			"target":    r.Target,
			"step":      sr.StepID,
			"tool":      sr.Tool,
			"exit_code": sr.ExitCode,
			"duration":  sr.Duration.String(),
			"bytes_out": len(sr.Stdout),
		}
		if sr.Skipped {
			entry["skipped"] = true
		}
		if len(sr.Stdout) > 0 {
			entry["stdout"] = string(sr.Stdout)
		}
		if sr.Err != nil {
			entry["error"] = sr.Err.Error()
		}
		if len(sr.Captured) > 0 {
			entry["captured"] = sr.Captured
		}
		if err := enc.Encode(entry); err != nil {
			return err
		}
	}
	return nil
}

// FormatMarkdown writes a human-readable summary.
func FormatMarkdown(w io.Writer, r Result) error {
	fmt.Fprintf(w, "# %s\n\n", r.Chain)
	fmt.Fprintf(w, "**Target:** %s  \n", r.Target)
	fmt.Fprintf(w, "**Elapsed:** %s  \n", r.Elapsed)
	fmt.Fprintf(w, "**Steps:** %d\n\n", len(r.Steps))

	for _, sr := range r.Steps {
		fmt.Fprintf(w, "## %s (`%s`)\n\n", sr.StepID, sr.Tool)
		if sr.Skipped {
			fmt.Fprintf(w, "- **Skipped** (condition false)\n\n")
			continue
		}
		fmt.Fprintf(w, "- Exit code: %d\n", sr.ExitCode)
		fmt.Fprintf(w, "- Duration: %s\n", sr.Duration)
		fmt.Fprintf(w, "- Output bytes: %d\n", len(sr.Stdout))
		if sr.Err != nil {
			fmt.Fprintf(w, "- Error: %s\n", sr.Err)
		}
		if len(sr.Captured) > 0 {
			fmt.Fprintf(w, "- Captured:\n")
			for k, v := range sr.Captured {
				fmt.Fprintf(w, "  - %s: `%s`\n", k, v)
			}
		}
		if len(sr.Stdout) > 0 {
			fmt.Fprintf(w, "\n```\n%s", string(sr.Stdout))
			if !strings.HasSuffix(string(sr.Stdout), "\n") {
				fmt.Fprintln(w)
			}
			fmt.Fprintf(w, "```\n\n")
		}
		// Surface stderr when the step failed (non-zero exit or
		// produced no stdout). Without this the operator sees just
		// "Exit code: 2 / Output bytes: 0" with no clue why the tool
		// rejected its input — and pipeline steps depend on each
		// other's stdout, so a silent stderr-only failure cascades.
		// Truncate aggressively (1 KiB) to keep chat-mode rendering
		// under provider message limits.
		if (sr.ExitCode != 0 || len(sr.Stdout) == 0) && len(sr.Stderr) > 0 {
			stderr := string(sr.Stderr)
			const max = 1024
			if len(stderr) > max {
				stderr = stderr[:max] + "\n[... stderr truncated]"
			}
			fmt.Fprintf(w, "- Stderr:\n```\n%s", stderr)
			if !strings.HasSuffix(stderr, "\n") {
				fmt.Fprintln(w)
			}
			fmt.Fprintf(w, "```\n\n")
		}
	}
	return nil
}

var htmlTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html><head>
<meta charset="utf-8">
<title>{{.Chain}}</title>
<style>
body { font-family: system-ui, sans-serif; max-width: 900px; margin: 2rem auto; padding: 0 1rem; }
h1 { border-bottom: 2px solid #333; padding-bottom: .5rem; }
.meta { color: #666; margin-bottom: 2rem; }
.step { margin-bottom: 2rem; border: 1px solid #ddd; border-radius: 4px; padding: 1rem; }
.step h2 { margin-top: 0; }
pre { background: #f5f5f5; padding: 1rem; overflow-x: auto; border-radius: 4px; }
.error { color: #c00; }
</style>
</head><body>
<h1>{{.Chain}}</h1>
<div class="meta">Target: {{.Target}} | Elapsed: {{.Elapsed}} | Steps: {{len .Steps}}</div>
{{range .Steps}}
<div class="step">
<h2>{{.StepID}} <code>{{.Tool}}</code></h2>
<p>Exit: {{.ExitCode}} | Duration: {{.Duration}} | Output: {{len .Stdout}} bytes</p>
{{if .Err}}<p class="error">Error: {{.Err}}</p>{{end}}
{{if .Stdout}}<pre>{{printf "%s" .Stdout}}</pre>{{end}}
</div>
{{end}}
</body></html>`))

// FormatHTML writes a minimal styled HTML report.
func FormatHTML(w io.Writer, r Result) error {
	return htmlTmpl.Execute(w, r)
}
