package autotron

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// rawChain is the YAML representation before duration parsing.
type rawChain struct {
	Name           string            `yaml:"name"`
	Description    string            `yaml:"description"`
	ScopeRequired  bool              `yaml:"scope_required"`
	ActiveRequired bool              `yaml:"active_required"`
	Inputs         map[string]string `yaml:"inputs"`
	Steps          []rawStep         `yaml:"steps"`
}

type rawStep struct {
	ID               string            `yaml:"id"`
	Tool             string            `yaml:"tool"`
	Args             []string          `yaml:"args"`
	InputFrom        string            `yaml:"input_from"`
	Parallel         bool              `yaml:"parallel"`
	Timeout          string            `yaml:"timeout"`
	Active           bool              `yaml:"active"`
	If               string            `yaml:"if"`
	Capture          map[string]string `yaml:"capture"`
	RequiresApproval bool              `yaml:"requires_approval"`
	// CaptureFindings is the YAML mirror of Step.CaptureFindings.
	// Loading without this field would silently disable the new
	// capture-derived persistence path for every chain regardless
	// of YAML — same regression class as the Parser field above.
	CaptureFindings map[string]CaptureFinding `yaml:"capture_findings"`
	// Parser names a registered parser (internal/parsers) whose
	// output is upserted to Neo4j when Runner.Graph is set. Empty
	// means "drop this step's output on the floor". Missing this
	// field previously silently disabled persistence for every
	// chain regardless of YAML — kept here as the load-side mirror
	// of Step.Parser to prevent that regression returning.
	Parser string `yaml:"parser"`
}

// LoadChain reads a chain definition from a YAML file.
func LoadChain(path string) (Chain, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Chain{}, fmt.Errorf("read chain %s: %w", path, err)
	}
	return ParseChain(data)
}

// ParseChain parses a chain definition from raw YAML bytes.
func ParseChain(data []byte) (Chain, error) {
	var raw rawChain
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return Chain{}, fmt.Errorf("parse chain yaml: %w", err)
	}

	if raw.Name == "" {
		return Chain{}, fmt.Errorf("chain name is required")
	}
	if len(raw.Steps) == 0 {
		return Chain{}, fmt.Errorf("chain must have at least one step")
	}

	c := Chain{
		Name:           raw.Name,
		Description:    raw.Description,
		ScopeRequired:  raw.ScopeRequired,
		ActiveRequired: raw.ActiveRequired,
		Inputs:         raw.Inputs,
	}

	seen := make(map[string]bool)
	for i, rs := range raw.Steps {
		if rs.Tool == "" {
			return Chain{}, fmt.Errorf("step %d: tool is required", i)
		}

		id := rs.ID
		if id == "" {
			id = fmt.Sprintf("step-%d", i)
		}
		if seen[id] {
			return Chain{}, fmt.Errorf("duplicate step ID: %q", id)
		}
		seen[id] = true

		if rs.InputFrom != "" && !seen[rs.InputFrom] {
			return Chain{}, fmt.Errorf("step %q: input_from %q references unknown step", id, rs.InputFrom)
		}

		var timeout time.Duration
		if rs.Timeout != "" {
			var err error
			timeout, err = time.ParseDuration(rs.Timeout)
			if err != nil {
				return Chain{}, fmt.Errorf("step %q: invalid timeout %q: %w", id, rs.Timeout, err)
			}
		}

		c.Steps = append(c.Steps, Step{
			ID:               id,
			Tool:             rs.Tool,
			Args:             rs.Args,
			InputFrom:        rs.InputFrom,
			Parallel:         rs.Parallel,
			Timeout:          timeout,
			Active:           rs.Active,
			If:               rs.If,
			Capture:          rs.Capture,
			RequiresApproval: rs.RequiresApproval,
			Parser:           rs.Parser,
			CaptureFindings:  rs.CaptureFindings,
		})
	}

	if err := validateParallelInputFrom(c.Steps); err != nil {
		return Chain{}, err
	}

	return c, nil
}

// validateParallelInputFrom rejects chains where a parallel step's input_from
// references another step in the same parallel batch.
func validateParallelInputFrom(steps []Step) error {
	var batch []string
	for _, s := range steps {
		if s.Parallel {
			if s.InputFrom != "" {
				for _, id := range batch {
					if s.InputFrom == id {
						return fmt.Errorf("step %q: input_from %q references a step in the same parallel batch", s.ID, s.InputFrom)
					}
				}
			}
			batch = append(batch, s.ID)
		} else {
			batch = nil
		}
	}
	return nil
}
