package autotron

import "testing"

// TestParseChain_PreservesParser is a regression guard for the bug
// where rawStep was missing the `Parser string yaml:"parser"` field,
// silently dropping every chain's parser configuration on YAML
// unmarshal. The downstream symptom: Step.Parser was always "", so
// Runner.runStep's persist gate never fired, and no chain output
// has been written to Neo4j for any pipeline since that field
// was omitted.
//
// If you re-introduce the same omission, this test fails immediately
// instead of the symptom (silently empty graph) surfacing weeks later
// in production.
func TestParseChain_PreservesParser(t *testing.T) {
	yaml := []byte(`
name: t
description: test
steps:
  - id: a
    tool: subfinder
    args: ["-d", "{{target}}"]
    parser: hostname_list
  - id: b
    tool: httpx
    parser: http_probe
    input_from: a
  - id: c
    tool: nuclei
    input_from: b
`)
	c, err := ParseChain(yaml)
	if err != nil {
		t.Fatalf("ParseChain: %v", err)
	}
	if len(c.Steps) != 3 {
		t.Fatalf("want 3 steps, got %d", len(c.Steps))
	}
	if c.Steps[0].Parser != "hostname_list" {
		t.Errorf("step a parser = %q, want hostname_list (yaml field dropped on unmarshal?)", c.Steps[0].Parser)
	}
	if c.Steps[1].Parser != "http_probe" {
		t.Errorf("step b parser = %q, want http_probe", c.Steps[1].Parser)
	}
	if c.Steps[2].Parser != "" {
		t.Errorf("step c parser = %q, want empty (no parser in yaml)", c.Steps[2].Parser)
	}
}
