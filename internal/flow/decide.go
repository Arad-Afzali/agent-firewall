package flow

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
)

// Action is what the firewall does with a tool call.
type Action int

const (
	// Allow forwards the tool call to the server.
	Allow Action = iota
	// Deny blocks the tool call.
	Deny
	// Ask pauses the tool call until the user confirms it.
	Ask
)

// String returns the lowercase name of the action.
func (a Action) String() string {
	switch a {
	case Allow:
		return "allow"
	case Deny:
		return "deny"
	case Ask:
		return "ask"
	default:
		return "unknown"
	}
}

// Call holds the inputs Decide needs for one tools/call request.
type Call struct {
	Server   string
	Tool     mcp.Tool
	Labels   []Label
	Args     json.RawMessage
	Hidden   bool
	Unlisted bool
	Dir      string // working folder of the server, for relative paths
	// NoHostCheck is set for a resource URI that the server listed itself and
	// that is not a web address: in note://welcome, "welcome" is not a host.
	NoHostCheck bool
}

// Verdict is the outcome of Decide.
type Verdict struct {
	Action Action
	Rules  []string
	Reason string
}

const (
	reasonHiddenTool   = "The tool is hidden from this session."
	reasonUnlistedTool = "The server has not listed this tool in this session, so it was not checked."
	reasonBadArgs      = "The tool arguments are not a valid JSON object."
	reasonOutside      = "A path argument points outside the allowed roots."
	reasonEgressHost   = "A URL host is not in the egress allow list."
	reasonTrifecta     = "This session has read untrusted content and private data, so sending data out is restricted."
)

// Decide evaluates every policy rule on a tool call in a fixed order and
// returns the combined verdict. It has no side effects and reads no clock.
func Decide(p *policy.Policy, s State, c Call) Verdict {
	if p == nil {
		p = policy.Default()
	}

	var rules []string
	var reasons []string
	hardDeny := false

	addDeny := func(rule, reason string) {
		rules = append(rules, rule)
		reasons = append(reasons, reason)
		hardDeny = true
	}

	if c.Hidden {
		addDeny("hidden-tool", reasonHiddenTool)
	}
	if c.Unlisted {
		addDeny("unlisted-tool", reasonUnlistedTool)
	}

	egress := slices.Contains(c.Labels, SinkEgress)
	items, err := walkArgs(c.Args)
	if err != nil {
		addDeny("bad-args", reasonBadArgs)
	} else {
		if checkRootsOutside(p.Servers[c.Server].Roots, c.Dir, items) {
			addDeny("path-outside-roots", reasonOutside)
		}
		if egress {
			if kind, found := findSecretInArgs(items); found {
				addDeny("secret-in-args", "The arguments appear to contain "+kind+".")
			}
		}
		if !c.NoHostCheck && checkHostsDenied(p.EgressAllow, egress, items) {
			addDeny("egress-host", reasonEgressHost)
		}
	}

	if p.OnTrifecta != policy.TrifectaAllow && egress && s.Tainted && s.Private {
		rules = append(rules, "trifecta")
		reasons = append(reasons, reasonTrifecta)
	}

	if len(rules) == 0 {
		return Verdict{Action: Allow}
	}

	action := Deny
	if !hardDeny && p.OnTrifecta == policy.TrifectaAsk {
		action = Ask
	}
	return Verdict{
		Action: action,
		Rules:  rules,
		Reason: strings.Join(reasons, " "),
	}
}
