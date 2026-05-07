package autotron

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestResolveToolPassThroughForUnknown verifies non-PD tool names are
// returned unchanged so we never second-guess tools like git/curl/etc.
func TestResolveToolPassThroughForUnknown(t *testing.T) {
	got := resolveTool(context.Background(), "definitely-not-a-pd-tool")
	if got != "definitely-not-a-pd-tool" {
		t.Fatalf("expected pass-through for unknown tool, got %q", got)
	}
}

// TestResolveToolFallbackWhenPathBinaryFailsProbe simulates the real-
// world case: a fake "httpx" sits earlier on PATH that does NOT match
// the PD signature. The resolver should walk pdSearchPaths and pick
// up a fake PD-signed binary planted in ~/.pdtm/go/bin.
//
// We do this hermetically by:
//   - building two tiny shell scripts (one impostor, one PD-like)
//   - pointing $HOME at a tempdir so pdSearchPaths picks up our fake
//   - prepending the impostor's directory to $PATH
//
// On failure modes we get a clear assertion instead of a real network
// call — the resolver's only side effect is exec'ing `-version`.
func TestResolveToolFallbackWhenPathBinaryFailsProbe(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("requires /bin/sh")
	}
	// Fresh cache per test; otherwise resolutions leak between runs.
	resolverCache.Range(func(k, _ any) bool {
		resolverCache.Delete(k)
		return true
	})

	tmp := t.TempDir()
	// Impostor: prints something WITHOUT the PD signature.
	impostorDir := filepath.Join(tmp, "bad")
	if err := os.MkdirAll(impostorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	impostor := filepath.Join(impostorDir, "httpx")
	writeScript(t, impostor, `#!/bin/sh
echo "Usage: httpx [OPTIONS] URL"
exit 2
`)

	// Real-PD-like: ~/.pdtm/go/bin/httpx prints the PD signature.
	pdtm := filepath.Join(tmp, ".pdtm", "go", "bin")
	if err := os.MkdirAll(pdtm, 0o755); err != nil {
		t.Fatal(err)
	}
	pdHttpx := filepath.Join(pdtm, "httpx")
	writeScript(t, pdHttpx, `#!/bin/sh
echo "[INF] Current Version: v1.6.0"
exit 0
`)

	// $HOME → tmp so pdSearchPaths finds our fake; PATH includes only
	// the impostor dir so the impostor wins LookPath.
	t.Setenv("HOME", tmp)
	t.Setenv("PATH", impostorDir)
	t.Setenv("GOPATH", "")
	t.Setenv("GOBIN", "")

	got := resolveTool(context.Background(), "httpx")
	if got != pdHttpx {
		t.Fatalf("expected fallback to %q, got %q", pdHttpx, got)
	}

	// Second call should hit the cache and return the same path
	// without re-probing — tested by deleting the script and
	// confirming we still get the cached value.
	if err := os.Remove(pdHttpx); err != nil {
		t.Fatal(err)
	}
	got = resolveTool(context.Background(), "httpx")
	if got != pdHttpx {
		t.Fatalf("expected cached %q, got %q", pdHttpx, got)
	}
}

// TestResolveToolReturnsOriginalWhenNothingMatches asserts that with
// no PD-signed binary anywhere, we hand back the bare tool name and
// let dispatchExec produce the canonical "executable file not found"
// error rather than fabricating something here.
func TestResolveToolReturnsOriginalWhenNothingMatches(t *testing.T) {
	resolverCache.Range(func(k, _ any) bool {
		resolverCache.Delete(k)
		return true
	})
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("PATH", tmp) // empty dir
	t.Setenv("GOPATH", "")
	t.Setenv("GOBIN", "")

	got := resolveTool(context.Background(), "nuclei")
	if got != "nuclei" {
		t.Fatalf("expected pass-through %q, got %q", "nuclei", got)
	}
}

func writeScript(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}
