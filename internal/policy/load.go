package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	// maxPolicySize caps afw.yaml to 1 MiB so a hostile file cannot exhaust memory.
	maxPolicySize = 1 << 20
	maxAliasDepth = 16
	maxNodes      = 50000
)

// LoadDefault reads the policy from DefaultPath. If no entry exists at that
// path it returns Default. Dangling symlinks, directories and permission errors
// are returned as errors so misconfiguration never silently falls back.
func LoadDefault() (*Policy, error) {
	path, err := DefaultPath()
	if err != nil {
		return nil, err
	}
	// Lstat (not Stat) so a dangling symlink is seen as present and fails in Load.
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Default(), nil
		}
		return nil, fmt.Errorf("policy: stat %s: %w", path, err)
	}
	return Load(path)
}

// Load reads and validates a policy file at path. The file must exist.
func Load(path string) (*Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("policy: open %s: %w", path, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("policy: stat %s: %w", path, err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("policy: %s: is a directory", path)
	}

	b, err := io.ReadAll(io.LimitReader(f, maxPolicySize+1))
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	if len(b) > maxPolicySize {
		return nil, fmt.Errorf("policy: %s: file exceeds 1 MiB limit", path)
	}
	return parse(b, path)
}

func parse(b []byte, path string) (*Policy, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return Default(), nil
		}
		return nil, fmt.Errorf("policy: %s: %w", path, err)
	}

	l := &loader{path: path, budget: maxNodes}
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		n := &extra
		if extra.Kind == yaml.DocumentNode && len(extra.Content) > 0 && extra.Content[0].Line > 0 {
			n = extra.Content[0]
		}
		return nil, l.err(n, "multiple YAML documents are not allowed")
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("policy: %s: %w", path, err)
	}

	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, fmt.Errorf("policy: %s: expected a YAML mapping", path)
	}
	root, err := l.deref(doc.Content[0])
	if err != nil {
		return nil, err
	}
	if isNull(root) && root.Value == "" {
		return Default(), nil // only "---" or comments, not a written-out null
	}
	if root.Kind != yaml.MappingNode {
		return nil, l.err(root, "top-level value must be a YAML mapping")
	}
	if len(root.Content) == 0 {
		return Default(), nil
	}

	p := Default()
	if err := l.loadTop(root, p); err != nil {
		return nil, err
	}
	return p, nil
}

type loader struct {
	path   string
	budget int
}

func (l *loader) deref(n *yaml.Node) (*yaml.Node, error) {
	l.budget--
	if l.budget < 0 {
		return nil, l.err(n, "policy document is too complex")
	}
	cur := n
	for depth := 0; cur != nil && cur.Kind == yaml.AliasNode; depth++ {
		if depth >= maxAliasDepth {
			return nil, l.err(n, "alias nesting is too deep")
		}
		if cur.Alias == nil {
			return nil, l.err(n, "unresolved alias")
		}
		cur = cur.Alias
	}
	if cur == nil {
		return nil, l.err(n, "unexpected empty node")
	}
	return cur, nil
}

func (l *loader) err(n *yaml.Node, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	if n != nil && n.Line > 0 {
		return fmt.Errorf("policy: %s: line %d: %s", l.path, n.Line, msg)
	}
	return fmt.Errorf("policy: %s: %s", l.path, msg)
}

func (l *loader) wrap(n *yaml.Node, key string, err error) error {
	if n != nil && n.Line > 0 {
		return fmt.Errorf("policy: %s: line %d: %s: %w", l.path, n.Line, key, err)
	}
	return fmt.Errorf("policy: %s: %s: %w", l.path, key, err)
}

func isNull(n *yaml.Node) bool {
	return n == nil || (n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null")
}

func joinKey(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

// iterSection skips null sections, verifies n is a mapping, and iterates it.
func (l *loader) iterSection(n *yaml.Node, prefix string, fn func(key string, kn, val *yaml.Node) error) error {
	if isNull(n) {
		return nil
	}
	if n.Kind != yaml.MappingNode {
		return l.err(n, "%s: must be a mapping", prefix)
	}
	return l.iterMap(n, prefix, fn)
}

// iterMap visits every pair in a mapping node, rejecting non-string and duplicate keys.
func (l *loader) iterMap(n *yaml.Node, prefix string, fn func(key string, kn, val *yaml.Node) error) error {
	seen := make(map[string]bool, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		kn, err := l.deref(n.Content[i])
		if err != nil {
			return err
		}
		if kn.Kind != yaml.ScalarNode || kn.ShortTag() != "!!str" {
			if prefix == "" {
				return l.err(kn, "mapping key must be a string")
			}
			return l.err(kn, "%s: mapping key must be a string", prefix)
		}
		if seen[kn.Value] {
			return l.err(kn, "duplicate key %q", joinKey(prefix, kn.Value))
		}
		seen[kn.Value] = true

		vn, err := l.deref(n.Content[i+1])
		if err != nil {
			return err
		}
		if err := fn(kn.Value, kn, vn); err != nil {
			return err
		}
	}
	return nil
}

func (l *loader) iterSeq(n *yaml.Node, fn func(elem *yaml.Node) error) error {
	for _, raw := range n.Content {
		elem, err := l.deref(raw)
		if err != nil {
			return err
		}
		if err := fn(elem); err != nil {
			return err
		}
	}
	return nil
}

func (l *loader) loadTop(root *yaml.Node, p *Policy) error {
	hasVersion := false
	err := l.iterMap(root, "", func(key string, kn, val *yaml.Node) error {
		switch key {
		case "version":
			hasVersion = true
			return l.loadVersion(val, p)
		case "mode":
			return l.setEnum(val, "mode", validModes, func(v string) { p.Mode = Mode(v) })
		case "on_trifecta":
			return l.setEnum(val, "on_trifecta", validTrifectaActions, func(v string) { p.OnTrifecta = TrifectaAction(v) })
		case "on_injected_output":
			return l.setEnum(val, "on_injected_output", validInjectedOutputActions, func(v string) { p.OnInjectedOutput = InjectedOutputAction(v) })
		case "detect":
			return l.iterSection(val, "detect", func(k string, kNode, vNode *yaml.Node) error {
				if k != "hide_at" {
					return l.err(kNode, "unknown key %q", joinKey("detect", k))
				}
				return l.setEnum(vNode, "detect.hide_at", validSeverities, func(v string) { p.Detect.HideAt = Severity(v) })
			})
		case "ml":
			return l.loadML(val, &p.ML)
		case "pins":
			return l.iterSection(val, "pins", func(k string, kNode, vNode *yaml.Node) error {
				if k != "on_unpinned" {
					return l.err(kNode, "unknown key %q", joinKey("pins", k))
				}
				return l.setEnum(vNode, "pins.on_unpinned", validUnpinnedActions, func(v string) { p.Pins.OnUnpinned = UnpinnedAction(v) })
			})
		case "flow":
			return l.iterSection(val, "flow", func(k string, kNode, vNode *yaml.Node) error {
				if k != "unknown_is_egress" {
					return l.err(kNode, "unknown key %q", joinKey("flow", k))
				}
				return l.setBool(vNode, "flow.unknown_is_egress", &p.Flow.UnknownIsEgress)
			})
		case "egress_allow":
			return l.loadEgressAllow(val, p)
		case "servers":
			return l.loadServers(val, p)
		default:
			return l.err(kn, "unknown key %q", key)
		}
	})
	if err != nil {
		return err
	}
	if !hasVersion {
		return l.err(root, "version: missing required key (must be %d)", Version)
	}
	return nil
}

func (l *loader) loadVersion(val *yaml.Node, p *Policy) error {
	var v int
	if val.Kind != yaml.ScalarNode || val.ShortTag() != "!!int" || val.Decode(&v) != nil {
		return l.err(val, "version: must be integer %d", Version)
	}
	if v != Version {
		return l.err(val, "version: got %d, must be %d", v, Version)
	}
	p.Version = v
	return nil
}

func (l *loader) loadML(n *yaml.Node, m *ML) error {
	return l.iterSection(n, "ml", func(key string, kn, val *yaml.Node) error {
		switch key {
		case "enabled":
			return l.setBool(val, "ml.enabled", &m.Enabled)
		case "threshold":
			return l.setThreshold(val, "ml.threshold", &m.Threshold)
		case "on_sidecar_down":
			return l.setEnum(val, "ml.on_sidecar_down", validSidecarDownActions, func(v string) { m.OnSidecarDown = SidecarDownAction(v) })
		default:
			return l.err(kn, "unknown key %q", joinKey("ml", key))
		}
	})
}

func (l *loader) loadEgressAllow(n *yaml.Node, p *Policy) error {
	if isNull(n) {
		return nil
	}
	if n.Kind != yaml.SequenceNode {
		return l.err(n, "egress_allow: must be a list of hosts")
	}
	hosts := make([]string, 0, len(n.Content))
	err := l.iterSeq(n, func(elem *yaml.Node) error {
		if isNull(elem) {
			return l.err(elem, "egress_allow: entry must not be null")
		}
		if elem.Kind != yaml.ScalarNode || elem.ShortTag() != "!!str" {
			return l.err(elem, "egress_allow: entry must be a host name or IP address string")
		}
		host, err := validateHost(elem.Value)
		if err != nil {
			return l.wrap(elem, "egress_allow", err)
		}
		hosts = append(hosts, host)
		return nil
	})
	if err == nil {
		p.EgressAllow = hosts
	}
	return err
}

func (l *loader) loadServers(n *yaml.Node, p *Policy) error {
	return l.iterSection(n, "servers", func(name string, kn, val *yaml.Node) error {
		if strings.TrimSpace(name) == "" {
			return l.err(kn, "servers: server name must not be empty")
		}
		var srv Server
		prefix := joinKey("servers", name)
		err := l.iterSection(val, prefix, func(key string, kNode, vNode *yaml.Node) error {
			switch key {
			case "roots":
				var err error
				srv.Roots, err = l.loadRoots(vNode, joinKey(prefix, "roots"))
				return err
			case "labels":
				var err error
				srv.Labels, err = l.loadLabels(vNode, joinKey(prefix, "labels"))
				return err
			case "resources":
				var err error
				srv.Resources, err = l.loadLabelList(vNode, joinKey(prefix, "resources"))
				return err
			case "prompts":
				var err error
				srv.Prompts, err = l.loadLabelList(vNode, joinKey(prefix, "prompts"))
				return err
			default:
				return l.err(kNode, "unknown key %q", joinKey(prefix, key))
			}
		})
		if err != nil {
			return err
		}
		p.Servers[name] = srv
		return nil
	})
}

func (l *loader) loadRoots(n *yaml.Node, key string) ([]string, error) {
	if isNull(n) {
		return nil, l.err(n, "%s: must not be null (remove the key to turn the check off)", key)
	}
	if n.Kind != yaml.SequenceNode {
		return nil, l.err(n, "%s: must be a list of paths", key)
	}
	if len(n.Content) == 0 {
		return nil, l.err(n, "%s: must have at least one entry (remove the key to turn the check off)", key)
	}
	roots := make([]string, 0, len(n.Content))
	err := l.iterSeq(n, func(elem *yaml.Node) error {
		if isNull(elem) {
			return l.err(elem, `%s: null entry (if you meant the home directory, write "~" in quotes)`, key)
		}
		if elem.Kind != yaml.ScalarNode || elem.ShortTag() != "!!str" {
			return l.err(elem, "%s: entry must be a path string", key)
		}
		r, err := expandRootPath(elem.Value)
		if err != nil {
			return l.wrap(elem, key, err)
		}
		roots = append(roots, r)
		return nil
	})
	return roots, err
}

func (l *loader) loadLabels(n *yaml.Node, key string) (map[string][]string, error) {
	if isNull(n) {
		return nil, nil
	}
	out := map[string][]string{}
	err := l.iterSection(n, key, func(tool string, kn, val *yaml.Node) error {
		if strings.TrimSpace(tool) == "" {
			return l.err(kn, "%s: tool name must not be empty", key)
		}
		labels, err := l.loadLabelList(val, joinKey(key, tool))
		if err != nil {
			return err
		}
		out[tool] = labels
		return nil
	})
	return out, err
}

func (l *loader) loadLabelList(n *yaml.Node, key string) ([]string, error) {
	if isNull(n) {
		return nil, l.err(n, "%s: must be a list of labels, not null (use [] for no labels)", key)
	}
	if n.Kind != yaml.SequenceNode {
		return nil, l.err(n, "%s: must be a list of labels", key)
	}
	// Allocate a non-nil slice even when empty so explicit [] stays
	// distinguishable from an absent tool entry.
	labels := make([]string, 0, len(n.Content))
	seen := make(map[string]bool, len(n.Content))
	err := l.iterSeq(n, func(elem *yaml.Node) error {
		v, err := l.parseEnum(elem, key, validLabels)
		if err != nil {
			return err
		}
		if seen[v] {
			return l.err(elem, "%s: duplicate label %q", key, v)
		}
		seen[v] = true
		labels = append(labels, v)
		return nil
	})
	return labels, err
}
