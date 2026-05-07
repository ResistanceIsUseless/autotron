package autotron

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"reflect"
	"strings"
)

// isTypedNilReader reports whether r is a non-nil interface wrapping
// a nil concrete pointer (e.g. (*bytes.Reader)(nil)). Such a value
// passes `r != nil` but panics when used. Reflection is the only way
// to detect it from a generic io.Reader.
func isTypedNilReader(r io.Reader) bool {
	v := reflect.ValueOf(r)
	switch v.Kind() {
	case reflect.Ptr, reflect.Map, reflect.Slice, reflect.Chan, reflect.Func, reflect.Interface:
		return v.IsNil()
	}
	return false
}

// stepDispatcher routes a step to the appropriate executor based on Tool type.
// Returns stdout, stderr, exit code, and error.
func stepDispatcher(ctx context.Context, step Step, expandedArgs []string, stdin io.Reader) (stdout, stderr []byte, exitCode int, err error) {
	switch step.Tool {
	case "http":
		return dispatchHTTP(ctx, expandedArgs)
	case "autotron":
		return dispatchAutotron(ctx, expandedArgs)
	case "browser":
		return dispatchBrowser(ctx, expandedArgs)
	case "mcp":
		return dispatchMCP(ctx, expandedArgs)
	default:
		return dispatchExec(ctx, step.Tool, expandedArgs, stdin)
	}
}

// dispatchExec runs an external command via exec.Command.
//
// stdin guard: a typed-nil io.Reader (e.g. (*bytes.Reader)(nil) wrapped
// in an interface) satisfies `stdin != nil` but panics when exec.Cmd's
// stdin-copy goroutine calls WriteTo on the nil concrete pointer. We
// reflect-check for that case and treat it as no stdin. Callers should
// declare stdin as io.Reader (not a concrete pointer type) to avoid
// the trap in the first place.
func dispatchExec(ctx context.Context, tool string, args []string, stdin io.Reader) ([]byte, []byte, int, error) {
	// Resolve PD tool name conflicts (e.g. python-httpx shadowing PD's
	// httpx). Pass-through for non-PD tools and when no resolution is
	// available — see tool_resolver.go for the full policy.
	resolved := resolveTool(ctx, tool)
	cmd := exec.CommandContext(ctx, resolved, args...)
	if stdin != nil && !isTypedNilReader(stdin) {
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

// dispatchBrowser renders a URL using headless Chrome via chromedp or the
// fieldkit-mcp web_render tool. Falls back to a simple HTTP fetch if neither
// is available.
// Args: [URL] or [URL, ACTION_JSON]
//   - URL: page to render
//   - ACTION_JSON: optional chromedp action script (click, type, wait, etc.)
func dispatchBrowser(ctx context.Context, args []string) ([]byte, []byte, int, error) {
	if len(args) == 0 {
		return nil, nil, 1, fmt.Errorf("browser step requires at least a URL argument")
	}

	url := args[0]

	// Try chromedp (direct headless Chrome) first — check if chrome is available.
	// Fall back to shelling out to fieldkit-mcp's web_render if chromedp isn't importable.
	// For now, use a simple exec approach: call headless chrome via CLI.

	// Strategy: use `google-chrome --headless --dump-dom <url>` or `chromium` variant.
	browsers := []string{"google-chrome", "chromium-browser", "chromium", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}
	for _, browser := range browsers {
		chromeArgs := []string{"--headless=new", "--dump-dom", "--no-sandbox", "--disable-gpu", url}
		stdout, stderr, exitCode, err := dispatchExec(ctx, browser, chromeArgs, nil)
		if err == nil || exitCode == 0 {
			return stdout, stderr, exitCode, nil
		}
		// Try next browser if this one wasn't found.
		if isExecNotFound(err) {
			continue
		}
		return stdout, stderr, exitCode, err
	}

	// Final fallback: plain HTTP fetch (loses JS rendering but still useful).
	return dispatchHTTP(ctx, args)
}

// isExecNotFound checks if an error indicates the binary was not found.
func isExecNotFound(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "not found") ||
		strings.Contains(err.Error(), "no such file") ||
		strings.Contains(err.Error(), "executable file not found")
}

// dispatchMCP invokes an MCP tool on a running server via JSON-RPC over stdin/stdout.
// This shells out to an MCP server binary and sends a tools/call request.
// Args: [SERVER_BIN, TOOL_NAME, INPUT_JSON] or [TOOL_NAME, INPUT_JSON] (uses fieldkit-mcp)
func dispatchMCP(ctx context.Context, args []string) ([]byte, []byte, int, error) {
	if len(args) < 2 {
		return nil, nil, 1, fmt.Errorf("mcp step requires at least [tool_name, input_json] or [server_bin, tool_name, input_json]")
	}

	serverBin := "fieldkit-mcp"
	toolName := args[0]
	inputJSON := args[1]

	if len(args) >= 3 {
		serverBin = args[0]
		toolName = args[1]
		inputJSON = args[2]
	}

	// Build JSON-RPC request for MCP tools/call.
	rpcRequest := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`,
		toolName, inputJSON)

	// Send to the MCP server via stdin, read response from stdout.
	stdin := strings.NewReader(rpcRequest + "\n")
	stdout, stderr, exitCode, err := dispatchExec(ctx, serverBin, nil, stdin)
	if err != nil {
		return stdout, stderr, exitCode, err
	}

	return stdout, stderr, exitCode, nil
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
