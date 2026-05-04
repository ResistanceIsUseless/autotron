// Package loader reads chain definitions from YAML files.
// It delegates to the root autotron package's LoadChain/ParseChain.
package loader

import (
	"github.com/resistanceisuseless/autotron"
)

// LoadChain reads a chain definition from a YAML file.
func LoadChain(path string) (autotron.Chain, error) {
	return autotron.LoadChain(path)
}

// ParseChain parses a chain definition from raw YAML bytes.
func ParseChain(data []byte) (autotron.Chain, error) {
	return autotron.ParseChain(data)
}
