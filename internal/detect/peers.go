package detect

import (
	"fmt"
	"sort"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// Peers runs the cross-server rules for the tools of one server when only the
// tool names of the other servers are known, as in a proxy.
type Peers struct {
	server string
	own    map[string]bool
	index  *crossToolIndex
	others []collisionTool
}

// NewPeers prepares the check of the tools own of server against others, which
// maps the name of each other server to the names of its tools. An entry for
// server itself is ignored.
func NewPeers(server string, own []mcp.Tool, others map[string][]string) *Peers {
	all := make(map[string][]mcp.Tool, len(others)+1)
	p := &Peers{server: server}
	for srv, names := range others {
		if srv == server {
			continue
		}
		names = append([]string(nil), names...)
		sort.Strings(names)
		for _, name := range names {
			all[srv] = append(all[srv], mcp.Tool{Name: name})
		}
	}
	for _, srv := range sortedToolServers(all) {
		for _, t := range all[srv] {
			if ct := newCollisionTool(srv, t); ct.norm != "" {
				p.others = append(p.others, ct)
			}
		}
	}
	all[server] = own
	p.index = buildCrossToolIndex(all)
	p.own = p.index.ownTools[server]
	return p
}

// Check returns the AFW-D008 and AFW-D009 findings for t. They are all about t,
// never about a tool of another server. A definition too big to read fully is
// left to CheckTool, which reports it as AFW-D012.
func (p *Peers) Check(t mcp.Tool) []Finding {
	if len(p.others) == 0 {
		return nil
	}
	var out []Finding
	for _, f := range checkToolCrossRefs(p.index, p.server, t) {
		if f.Rule != idOversize {
			out = append(out, f)
		}
	}

	a := newCollisionTool(p.server, t)
	if a.norm == "" {
		return out
	}
	var fields []fieldText
	walked := false
	for _, b := range p.others {
		exact, near, lookalike := matchNames(a, b)
		if !exact && !near && !lookalike {
			continue
		}
		if !walked {
			walked = true
			walkToolTracked(t, func(field, text string) {
				fields = append(fields, fieldText{field: field, text: text})
			})
		}
		field, snippet, mentions := fieldsMentionOther(fields, p.server, b, p.own[b.norm])
		switch {
		case mentions:
			out = append(out, collisionFinding(a, b, exact, High, field, snippet))
		case lookalike:
			// When b is the one that imitates, the finding is not about t.
			if a.imitates(b) {
				out = append(out, lookalikeFinding(a, b))
			}
		default:
			out = append(out, collisionFinding(a, b, exact, Medium, "name", ""))
		}
	}
	return out
}

// SameDefinition is the AFW-D009 finding for a tool that another server has
// with exactly the same definition.
func SameDefinition(server, tool, other string) Finding {
	return Finding{
		Rule:     idNameCollision,
		Severity: Medium,
		Server:   server,
		Tool:     tool,
		Field:    "name",
		Message:  fmt.Sprintf("Tool %q has the same definition on server %q.", SanitizeEvidence(tool), SanitizeEvidence(other)),
		Evidence: SanitizeEvidence(fmt.Sprintf("%s <-> %s/%s", tool, other, tool)),
	}
}
