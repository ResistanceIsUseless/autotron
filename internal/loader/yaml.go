// Package loader reads chain definitions from YAML files.
package loader

import (
	"fmt"
	"os"
	"time"

	"github.com/resistanceisuseless/autotron"
	"gopkg.in/yaml.v3"
)

// rawChain is the YAML representation before duration parsing.
type rawChain struct {
	Name           string    `yaml:"name"`
	Description    string    `yaml:"description"`
	ScopeRequired  bool      `yaml:"scope_required"`
	ActiveRequired bool      `yaml:"active_required"`
	Steps          []rawStep `yaml:"steps"`
}

type rawStep struct {
	ID        string `yaml:"id"`
	Tool      string `yaml:"tool"`
	Args      []string `yaml:"args"`
	InputFrom string `yaml:"input_from"`
	Parallel  bool   `yaml:"parallel"`
	Timeout   string `yaml:"timeout"`
	Active    bool   `yaml:"active"`
}

// LoadChain reads a chain definition from a YAML file.
func LoadChain(path string) (autotron.Chain, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return autotron.Chain{}, fmt.Errorf("read chain %s: %w", path, err)
	}
	return ParseChain(data)
}

// ParseChain parses a chain definition from raw YAML bytes.
func ParseChain(data []byte) (autotron.Chain, error) {
	var raw rawChain
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return autotron.Chain{}, fmt.Errorf("parse chain yaml: %w", err)
	}

	if raw.Name == "" {
		return autotron.Chain{}, fmt.Errorf("chain name is required")
	}
	if len(raw.Steps) == 0 {
		return autotron.Chain{}, fmt.Errorf("chain must have at least one step")
	}

	c := autotron.Chain{
		Name:           raw.Name,
		Description:    raw.Description,
		ScopeRequired:  raw.ScopeRequired,
		ActiveRequired: raw.ActiveRequired,
	}

	seen := make(map[string]bool)
	for i, rs := range raw.Steps {
		if rs.Tool == "" {
			return autotron.Chain{}, fmt.Errorf("step %d: tool is required", i)
		}

		id := rs.ID
		if id == "" {
			id = fmt.Sprintf("step-%d", i)
		}
		if seen[id] {
			return autotron.Chain{}, fmt.Errorf("duplicate step ID: %q", id)
		}
		seen[id] = true

		// Validate input_from references.
		if rs.InputFrom != "" && !seen[rs.InputFrom] {
			return autotron.Chain{}, fmt.Errorf("step %q: input_from %q references unknown step", id, rs.InputFrom)
		}

		var timeout time.Duration
		if rs.Timeout != "" {
			var err error
			timeout, err = time.ParseDuration(rs.Timeout)
			if err != nil {
				return autotron.Chain{}, fmt.Errorf("step %q: invalid timeout %q: %w", id, rs.Timeout, err)
			}
		}

		c.Steps = append(c.Steps, autotron.Step{
			ID:        id,
			Tool:      rs.Tool,
			Args:      rs.Args,
			InputFrom: rs.InputFrom,
			Parallel:  rs.Parallel,
			Timeout:   timeout,
			Active:    rs.Active,
		})
	}

	return c, nil
}
