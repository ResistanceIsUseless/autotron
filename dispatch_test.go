package autotron

import (
	"bytes"
	"context"
	"io"
	"testing"
)

// TestIsTypedNilReader pins the reflection check used to defuse the
// typed-nil interface trap. A nil interface is not a typed-nil; a
// non-nil concrete value (even a zero-length bytes.Reader) isn't
// either; only an interface wrapping a nil concrete pointer counts.
func TestIsTypedNilReader(t *testing.T) {
	cases := []struct {
		name string
		in   io.Reader
		want bool
	}{
		{"nil interface", nil, false},
		{"typed nil *bytes.Reader", (*bytes.Reader)(nil), true},
		{"empty bytes.Reader", bytes.NewReader(nil), false},
		{"populated bytes.Reader", bytes.NewReader([]byte("x")), false},
	}
	for _, c := range cases {
		if got := isTypedNilReader(c.in); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// TestDispatchExec_TypedNilStdin ensures a typed-nil reader does not
// reach exec.Cmd. Before the fix this would panic in the cmd's
// stdin-copy goroutine on `WriteTo` against a nil *bytes.Reader.
//
// We invoke `true`, which is on PATH on every POSIX system the
// project supports (CI runners and developer macs). If `true` isn't
// available the test skips rather than failing — autotron's exec
// dispatch is exercised more thoroughly elsewhere.
func TestDispatchExec_TypedNilStdin(t *testing.T) {
	var typedNil *bytes.Reader // nil concrete pointer
	var stdin io.Reader = typedNil

	stdout, stderr, code, err := dispatchExec(context.Background(), "true", nil, stdin)
	if err != nil {
		t.Skipf("`true` unavailable on this host: %v", err)
	}
	if code != 0 {
		t.Errorf("exit code = %d, want 0; stderr=%s", code, stderr)
	}
	if len(stdout) != 0 {
		t.Errorf("stdout non-empty: %q", stdout)
	}
}
