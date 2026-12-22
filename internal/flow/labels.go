package flow

import (
	"fmt"
	"slices"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
)

// allLabels fixes the order in which labels are returned.
var allLabels = []Label{SourceUntrusted, DataPrivate, SinkEgress}

// Labeler assigns flow labels to tools. The first of these that knows the tool
// wins: the policy file, the built-in catalogue, the guess (ARCHITECTURE §8).
type Labeler struct {
	policy    *policy.Policy
	catalogue catalogue
	packages  map[string]string // server name -> catalogue package
}

// NewLabeler returns a Labeler for the given policy (nil means the defaults).
// commands maps each configured server name to its command line, which is how
// the catalogue recognises the server: its name is the user's choice and proves
// nothing.
func NewLabeler(p *policy.Policy, commands map[string][]string) (*Labeler, error) {
	if p == nil {
		p = policy.Default()
	}
	cat, err := parseCatalogue(catalogueYAML)
	if err != nil {
		return nil, err
	}
	for name, server := range p.Servers {
		for tool, raw := range server.Labels {
			if _, err := parseLabels(raw); err != nil {
				return nil, fmt.Errorf("flow: policy: %s/%s: %w", name, tool, err)
			}
		}
	}
	packages := make(map[string]string, len(commands))
	for server, command := range commands {
		packages[server] = cat.packageOf(command)
	}
	return &Labeler{policy: p, catalogue: cat, packages: packages}, nil
}

// Labels returns what tool t of the named server can do, without duplicates
// and in a fixed order. The caller may change the returned slice.
func (l *Labeler) Labels(server string, t mcp.Tool) []Label {
	if raw, ok := l.policy.Servers[server].Labels[t.Name]; ok {
		set := make(map[Label]bool)
		for _, s := range raw {
			set[Label(s)] = true
		}
		return ordered(set)
	}
	if labels, ok := l.catalogue[l.packages[server]][t.Name]; ok {
		return slices.Clone(labels)
	}
	set := guess(t)
	if len(set) == 0 && l.policy.Flow.UnknownIsEgress {
		set[SinkEgress] = true
	}
	return ordered(set)
}

func ordered(set map[Label]bool) []Label {
	out := []Label{}
	for _, l := range allLabels {
		if set[l] {
			out = append(out, l)
		}
	}
	return out
}

// parseLabels turns label strings into ordered labels, refusing unknown and
// repeated ones.
func parseLabels(raw []string) ([]Label, error) {
	set := make(map[Label]bool)
	for _, s := range raw {
		l := Label(s)
		if !slices.Contains(allLabels, l) {
			return nil, fmt.Errorf("unknown label %q", s)
		}
		if set[l] {
			return nil, fmt.Errorf("label %q is listed twice", s)
		}
		set[l] = true
	}
	return ordered(set), nil
}
