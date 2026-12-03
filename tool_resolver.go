package autotron

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Tool name conflicts on PATH are a real and surprising failure mode:
// Python's `httpx` CLI (from python-httpx) shadows ProjectDiscovery's
// `httpx` when pyenv shims sit ahead of $GOPATH/bin. The wrong binary
// "succeeds" exec.LookPath but then fails with cryptic flag errors.
//
// The resolver below probes known-conflicting tool names and, if the
// PATH winner doesn't behave like the ProjectDiscovery binary we want,
// falls back to canonical install locations. Resolutions are cached for
// the process lifetime — a runner that runs subfinder→dnsx→httpx→nuclei
// only pays the probe cost once per tool.
//
// Tools NOT in pdTools are passed through unchanged: we only second-
// guess PATH for tools we know have name collisions in the wild.

// pdTools lists ProjectDiscovery tools whose names commonly collide
// with other binaries on user systems. The list is intentionally
// narrow — adding a tool here means we'll spawn an extra `-version`
// probe the first time the runner sees that tool name.
var pdTools = map[string]bool{
	"httpx":      true, // python-httpx shim
	"subfinder":  true,
	"dnsx":       true,
	"nuclei":     true,
	"katana":     true,
	"naabu":      true,
	"asnmap":     true,
	"tlsx":       true,
	"shuffledns": true,
	"mapcdn":     true,
}

// pdSignatures lists case-insensitive substrings that, in combination
// with `-version` exiting 0, identify a binary as the genuine PD
// article. Different PD tools emit different banners but converge on
// either "Current Version:" (subfinder/dnsx/httpx/katana) or
// "Engine Version:" (nuclei). The "projectdiscovery" entry catches
// binaries that include the org name in their banner directly.
//
// Note: PD tools wrap their banners in ANSI color codes (e.g.
// `[\x1b[34mINF\x1b[0m] Current Version: v2.7.1`). The "[INF]" prefix
// is therefore unreliable as a substring match; the bare "Version:"
// fragments are not. The exit-code-0 gate in probeIsPD prevents
// random binaries that happen to mention "version" in error text
// (e.g. "unknown option, see --version") from passing.
var pdSignatures = []string{
	"projectdiscovery",
	"current version:", // subfinder, dnsx, httpx, katana, asnmap, tlsx
	"engine version:",  // nuclei
}

// pdSearchPaths is the ordered list of install locations the resolver
// consults when the PATH winner fails the signature check. ~/.pdtm
// (PD Tool Manager) is the canonical install path; ~/go/bin is the
// classic `go install` destination; /usr/local/bin/opt are catch-alls.
//
// The list is built lazily because $HOME isn't stable in test contexts.
func pdSearchPaths(tool string) []string {
	home, _ := os.UserHomeDir()
	gobin := os.Getenv("GOBIN")
	gopath := os.Getenv("GOPATH")
	if gopath == "" && home != "" {
		gopath = filepath.Join(home, "go")
	}

	paths := []string{}
	if home != "" {
		paths = append(paths, filepath.Join(home, ".pdtm", "go", "bin", tool))
	}
	if gobin != "" {
		paths = append(paths, filepath.Join(gobin, tool))
	}
	if gopath != "" {
		paths = append(paths, filepath.Join(gopath, "bin", tool))
	}
	paths = append(paths,
		"/usr/local/bin/"+tool,
		"/opt/homebrew/bin/"+tool,
	)
	return paths
}

// resolverCache stores the outcome (resolved path or original name)
// keyed by requested tool name. nil values are NOT cached — only
// successful resolutions, so a transient probe failure won't
// permanently mis-route the tool.
var (
	resolverCache   sync.Map // map[string]string
	resolverProbeMu sync.Mutex
)

// resolveTool returns the path to invoke for the given tool name.
//
// Behavior:
//  1. If tool is not in pdTools, return tool unchanged (PATH lookup
//     happens in exec.Command).
//  2. If a previous successful resolution is cached, return it.
//  3. Probe `<PATH-resolved tool> -version` with a 3s timeout.
//     If output contains "projectdiscovery", cache and return the
//     PATH-resolved absolute path.
//  4. Otherwise iterate pdSearchPaths(); the first existing executable
//     that passes the signature probe is cached and returned.
//  5. If nothing passes, return the original tool name and let
//     dispatchExec surface the failure with full stderr — better than
//     fabricating a misleading error here.
//
// Probes are serialized via resolverProbeMu so a burst of parallel
// chain steps for the same tool only pays the cost once.
func resolveTool(ctx context.Context, tool string) string {
	if !pdTools[tool] {
		return tool
	}
	if cached, ok := resolverCache.Load(tool); ok {
		return cached.(string)
	}

	resolverProbeMu.Lock()
	defer resolverProbeMu.Unlock()
	// Re-check after acquiring the lock — another goroutine may have
	// resolved while we waited.
	if cached, ok := resolverCache.Load(tool); ok {
		return cached.(string)
	}

	// Step 1: try whatever's first on PATH.
	if path, err := exec.LookPath(tool); err == nil {
		if probeIsPD(ctx, path) {
			resolverCache.Store(tool, path)
			return path
		}
	}

	// Step 2: walk known PD install locations.
	for _, candidate := range pdSearchPaths(tool) {
		if _, err := os.Stat(candidate); err != nil {
			continue
		}
		if probeIsPD(ctx, candidate) {
			resolverCache.Store(tool, candidate)
			return candidate
		}
	}

	// Step 3: give up. dispatchExec will produce a useful error from
	// stderr; we return the original name so PATH-based not-found
	// errors include the bare tool name as the user typed it.
	return tool
}

// ResolveTool exposes the runtime's PATH conflict handling to diagnostic
// commands without duplicating its ProjectDiscovery-specific checks.
func ResolveTool(ctx context.Context, tool string) string {
	return resolveTool(ctx, tool)
}

// probeIsPD returns true if running `<binary> -version` exits 0 AND
// the combined output matches any pdSignatures entry. Both stdout and
// stderr are inspected because PD tools emit the version banner via
// gologger (stderr-by-default in newer versions, stdout in older).
//
// The exit-code gate is the key discriminator versus Python's httpx
// CLI: PD tools handle `-version` natively and exit 0; Python httpx
// rejects `-version` with exit 2.
func probeIsPD(ctx context.Context, binary string) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, binary, "-version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Non-zero exit OR exec failure — not a PD tool, or
		// flag-incompatible (which for our purposes means the same).
		return false
	}
	lower := strings.ToLower(string(out))
	for _, sig := range pdSignatures {
		if strings.Contains(lower, sig) {
			return true
		}
	}
	return false
}

// describeResolverState produces a human-readable line per known PD
// tool showing where it resolved to. Used by diagnostic commands so
// users can see at a glance which httpx/nuclei is going to be invoked.
// Not called from the hot path.
func describeResolverState(ctx context.Context) string {
	var b strings.Builder
	for tool := range pdTools {
		path := resolveTool(ctx, tool)
		switch {
		case path == tool:
			fmt.Fprintf(&b, "  %-12s NOT FOUND (no PD signature on PATH or known install dirs)\n", tool)
		case path == tool: // unreachable; kept for symmetry
		default:
			fmt.Fprintf(&b, "  %-12s %s\n", tool, path)
		}
	}
	return b.String()
}
