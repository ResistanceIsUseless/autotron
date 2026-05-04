package autotron

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
)

// stepDispatcher routes a step to the appropriate executor based on Tool type.
// Returns stdout, stderr, exit code, and error.
func stepDispatcher(ctx context.Context, step Step, expandedArgs []string, stdin io.Reader) (stdout, stderr []byte, exitCode int, err error) {
	switch step.Tool {
	case "http":
		return dispatchHTTP(ctx, expandedArgs)
	case "autotron":
		return dispatchAutotron(ctx, expandedArgs)
	case "browser":
		return nil, nil, 1, fmt.Errorf("browser step type not yet implemented (deferred to Phase 2d)")
	case "mcp":
		return nil, nil, 1, fmt.Errorf("mcp step type not yet implemented (deferred to Phase 2d)")
	default:
		return dispatchExec(ctx, step.Tool, expandedArgs, stdin)
	}
}

// dispatchExec runs an external command via exec.Command.
func dispatchExec(ctx context.Context, tool string, args []string, stdin io.Reader) ([]byte, []byte, int, error) {
	cmd := exec.CommandContext(ctx, tool, args...)
	if stdin != nil {
		cmd.Stdin = stdin
	}

	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	runErr := cmd.Run()
	if runErr != nil {
		if e, ok := runErr.(*exec.ExitError); ok {
			return outBuf.Bytes(), errBuf.Bytes(), e.ExitCode(), nil
		}
		return outBuf.Bytes(), errBuf.Bytes(), -1, runErr
	}
	return outBuf.Bytes(), errBuf.Bytes(), 0, nil
}

// dispatchHTTP performs an HTTP request.
// Args convention: [URL] or [METHOD, URL] or [METHOD, URL, BODY]
// Headers can be passed as "Header: Value" args after URL/body.
func dispatchHTTP(ctx context.Context, args []string) ([]byte, []byte, int, error) {
	if len(args) == 0 {
		return nil, nil, 1, fmt.Errorf("http step requires at least a URL argument")
	}

	method := "GET"
	url := args[0]
	var body io.Reader
	var headers []string

	switch {
	case len(args) >= 3:
		method = strings.ToUpper(args[0])
		url = args[1]
		// Check if third arg is a header (contains ":") or body.
		if strings.Contains(args[2], ": ") && !strings.HasPrefix(args[2], "{") {
			headers = args[2:]
		} else {
			body = strings.NewReader(args[2])
			headers = args[3:]
		}
	case len(args) == 2:
		// Could be [METHOD, URL] or [URL, Header].
		upper := strings.ToUpper(args[0])
		if upper == "GET" || upper == "POST" || upper == "PUT" || upper == "DELETE" || upper == "PATCH" || upper == "HEAD" || upper == "OPTIONS" {
			method = upper
			url = args[1]
		} else {
			// First is URL, second is header.
			headers = args[1:]
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, nil, 1, fmt.Errorf("create request: %w", err)
	}

	for _, h := range headers {
		parts := strings.SplitN(h, ": ", 2)
		if len(parts) == 2 {
			req.Header.Set(parts[0], parts[1])
		}
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		errMsg := []byte(err.Error())
		return nil, errMsg, 1, nil
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, []byte(err.Error()), 1, nil
	}

	exitCode := 0
	if resp.StatusCode >= 400 {
		exitCode = 1
	}

	statusLine := []byte(fmt.Sprintf("HTTP %d %s\n", resp.StatusCode, resp.Status))
	var stderr bytes.Buffer
	stderr.Write(statusLine)

	return respBody, stderr.Bytes(), exitCode, nil
}

// dispatchAutotron runs a sub-chain (chain composition).
// First arg = chain path. Remaining args parsed as key=value inputs.
func dispatchAutotron(ctx context.Context, args []string) ([]byte, []byte, int, error) {
	if len(args) == 0 {
		return nil, nil, 1, fmt.Errorf("autotron step requires chain path as first argument")
	}

	chain, err := LoadChain(args[0])
	if err != nil {
		return nil, []byte(err.Error()), 1, nil
	}

	// Parse remaining args as key=value inputs.
	inputs := make(map[string]string)
	target := ""
	for _, arg := range args[1:] {
		if k, v, ok := strings.Cut(arg, "="); ok {
			if k == "target" {
				target = v
			} else {
				inputs[k] = v
			}
		}
	}

	// Sub-chain runner without scope/audit (inherits from parent via context).
	runner := &Runner{}
	result, err := runner.Run(ctx, chain, target, inputs)
	if err != nil {
		return nil, []byte(err.Error()), 1, nil
	}

	// Concatenate all step stdout as output.
	var buf bytes.Buffer
	for _, sr := range result.Steps {
		buf.Write(sr.Stdout)
	}
	return buf.Bytes(), nil, 0, nil
}
