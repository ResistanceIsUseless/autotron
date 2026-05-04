package autotron

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
)

// InteractiveApproval returns an ApprovalFunc that prompts the operator on
// the given reader/writer (typically os.Stdin/os.Stdout).
// Accepts "y", "yes" (case-insensitive). Anything else denies.
func InteractiveApproval(r io.Reader, w io.Writer) ApprovalFunc {
	return func(ctx context.Context, stepID, tool string, args []string, target string) error {
		fmt.Fprintf(w, "\n╔══ APPROVAL REQUIRED ══════════════════════════════════════\n")
		fmt.Fprintf(w, "║ Step:   %s\n", stepID)
		fmt.Fprintf(w, "║ Tool:   %s\n", tool)
		fmt.Fprintf(w, "║ Target: %s\n", target)
		if len(args) > 0 {
			fmt.Fprintf(w, "║ Args:   %s\n", strings.Join(args, " "))
		}
		fmt.Fprintf(w, "╚══════════════════════════════════════════════════════════\n")
		fmt.Fprintf(w, "Approve? [y/N]: ")

		scanner := bufio.NewScanner(r)
		if !scanner.Scan() {
			return fmt.Errorf("no input received — step denied")
		}
		input := strings.TrimSpace(strings.ToLower(scanner.Text()))
		if input == "y" || input == "yes" {
			return nil
		}
		return fmt.Errorf("operator denied step %s", stepID)
	}
}

// AutoApproveAll returns an ApprovalFunc that approves everything.
// Use only in automated/testing contexts.
func AutoApproveAll() ApprovalFunc {
	return func(ctx context.Context, stepID, tool string, args []string, target string) error {
		return nil
	}
}

// DefaultInteractiveApproval is InteractiveApproval wired to stdin/stdout.
func DefaultInteractiveApproval() ApprovalFunc {
	return InteractiveApproval(os.Stdin, os.Stdout)
}
