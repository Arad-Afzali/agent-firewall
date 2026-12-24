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
		if server.Resources != nil {
			if _, err := parseLabels(server.Resources); err != nil {
				return nil, fmt.Errorf("flow: policy: %s/resources: %w", name, err)
			}
		}
		if server.Prompts != nil {
			if _, err := parseLabels(server.Prompts); err != nil {
				return nil, fmt.Errorf("flow: policy: %s/prompts: %w", name, err)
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
		return labelsFromStrings(raw)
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

// ResourceLabels returns the flow labels for a resource read or subscription
// on server. If servers.<server>.resources is configured (non-nil), it
// replaces the default completely, including the egress guess. Otherwise
// resources default to source:untrusted and data:private, plus sink:egress
// when the server did not list this exact URI in this session and it is not a
// file on this machine: the model may have written the URI, and an address can
// carry data out.
func (l *Labeler) ResourceLabels(server, uri string, listed bool) []Label {
	if raw := l.policy.Servers[server].Resources; raw != nil {
		return labelsFromStrings(raw)
	}
	set := map[Label]bool{
		SourceUntrusted: true,
		DataPrivate:     true,
	}
	if !listed && !isLocalFileURI(uri) {
		set[SinkEgress] = true
	}
	return ordered(set)
}

// PromptLabels returns the flow labels for prompts/get on server. If
// servers.<server>.prompts is configured (non-nil), those labels are returned;
// otherwise prompts default to no labels because the user picks them and their
// text is scanned.
func (l *Labeler) PromptLabels(server string) []Label {
	if raw := l.policy.Servers[server].Prompts; raw != nil {
		return labelsFromStrings(raw)
	}
	return []Label{}
}

func labelsFromStrings(raw []string) []Label {
	set := make(map[Label]bool, len(raw))
	for _, s := range raw {
		set[Label(s)] = true
	}
	return ordered(set)
}

// isLocalFileURI is false for file://host/path: opening it can contact host.
func isLocalFileURI(raw string) bool {
	if !hasFileScheme(raw) {
		return false
	}
	_, ok := parseFileURL(raw)
	return ok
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
