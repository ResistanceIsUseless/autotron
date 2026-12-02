package autotron

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidatorChainFilesRequireActiveScope(t *testing.T) {
	tests := []struct {
		class string
		file  string
	}{
		{class: "xss", file: "validate-xss.yaml"},
		{class: "sqli", file: "validate-sqli.yaml"},
		{class: "ssrf", file: "validate-ssrf.yaml"},
		{class: "rce", file: "validate-rce.yaml"},
		{class: "idor", file: "validate-idor.yaml"},
	}

	for _, tt := range tests {
		t.Run(tt.class, func(t *testing.T) {
			chain, err := LoadChain(filepath.Join("chains", tt.file))
			if err != nil {
				t.Fatalf("load validator chain: %v", err)
			}
			if !chain.ScopeRequired || !chain.ActiveRequired {
				t.Fatalf("validator chain %q must require scoped active authorization", chain.Name)
			}
		})
	}
}

func TestAllValidationChainsRequireScope(t *testing.T) {
	entries, err := os.ReadDir("chains")
	if err != nil {
		t.Fatalf("read chains directory: %v", err)
	}

	count := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, "validate-") || !strings.HasSuffix(name, ".yaml") {
			continue
		}
		count++

		chain, err := LoadChain(filepath.Join("chains", name))
		if err != nil {
			t.Errorf("load %s: %v", name, err)
			continue
		}
		if !chain.ScopeRequired {
			t.Errorf("%s must require scope validation", name)
		}
	}
	if count == 0 {
		t.Fatal("expected at least one validation chain")
	}
}
