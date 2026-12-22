package flow

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v3"
)

//go:embed catalogue.yaml
var catalogueYAML []byte

// catalogue maps a server package to its tools and their labels. A tool with an
// empty list is known to need no label, unlike a tool that is missing.
type catalogue map[string]map[string][]Label

// parseCatalogue decodes catalogue.yaml. It is as strict as the policy file: a
// typo here would quietly weaken every installation.
func parseCatalogue(data []byte) (catalogue, error) {
	var entries []struct {
		Packages []string            `yaml:"packages"`
		Tools    map[string][]string `yaml:"tools"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("flow: catalogue: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("flow: catalogue: more than one YAML document")
	}

	cat := make(catalogue)
	for i, e := range entries {
		if len(e.Packages) == 0 || len(e.Tools) == 0 {
			return nil, fmt.Errorf("flow: catalogue: entry %d needs packages and tools", i+1)
		}
		tools, err := parseTools(e.Tools)
		if err != nil {
			return nil, fmt.Errorf("flow: catalogue: %s: %w", e.Packages[0], err)
		}
		for _, pkg := range e.Packages {
			if _, ok := cat[pkg]; ok || pkg == "" {
				return nil, fmt.Errorf("flow: catalogue: entry %d: empty or repeated package %q", i+1, pkg)
			}
			cat[pkg] = tools
		}
	}
	if len(cat) == 0 {
		return nil, errors.New("flow: catalogue: no entries")
	}
	return cat, nil
}

func parseTools(raw map[string][]string) (map[string][]Label, error) {
	tools := make(map[string][]Label, len(raw))
	for name, list := range raw {
		if name == "" || list == nil {
			return nil, fmt.Errorf("tool %q needs a name and a list of labels", name)
		}
		labels, err := parseLabels(list)
		if err != nil {
			return nil, fmt.Errorf("tool %q: %w", name, err)
		}
		tools[name] = labels
	}
	return tools, nil
}
