package parsers

import (
	"path/filepath"
	"testing"

	"github.com/resistanceisuseless/autotron/internal/config"
)

func TestEnabledEnrichersHaveRegisteredParsers(t *testing.T) {
	cfg, err := config.LoadEnrichers(filepath.Join("..", "..", "configs", "enrichers.yaml"))
	if err != nil {
		t.Fatalf("load enrichers: %v", err)
	}

	for _, enricher := range cfg.EnabledEnrichers() {
		if _, err := Get(enricher.Parser); err != nil {
			t.Errorf("enabled enricher %q references unregistered parser %q: %v", enricher.Name, enricher.Parser, err)
		}
	}
}
