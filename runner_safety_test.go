package autotron

import (
	"context"
	"strings"
	"testing"
)

func TestRunFailsClosedWhenRequiredControlsAreUnavailable(t *testing.T) {
	tests := []struct {
		name        string
		chain       Chain
		wantMessage string
	}{
		{
			name:        "scope-required chain without scope",
			chain:       Chain{Name: "scope-chain", ScopeRequired: true, Steps: []Step{{Tool: "noop"}}},
			wantMessage: "requires scope validation",
		},
		{
			name:        "active-required chain without scope",
			chain:       Chain{Name: "active-chain", ActiveRequired: true, Steps: []Step{{Tool: "noop"}}},
			wantMessage: "requires scope validation",
		},
		{
			name:        "active step without scope",
			chain:       Chain{Name: "active-step", Steps: []Step{{ID: "probe", Tool: "noop", Active: true}}},
			wantMessage: "active step",
		},
		{
			name:        "approval-required step without approval handler",
			chain:       Chain{Name: "approval-step", Steps: []Step{{ID: "confirm", Tool: "noop", RequiresApproval: true}}},
			wantMessage: "requires approval",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := (&Runner{}).Run(context.Background(), tt.chain, "example.com", nil)
			if err == nil || !strings.Contains(err.Error(), tt.wantMessage) {
				t.Fatalf("Run error = %v, want message containing %q", err, tt.wantMessage)
			}
		})
	}
}
