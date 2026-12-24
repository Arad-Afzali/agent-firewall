package flow

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
)

const reasonSessionState = "The session state could not be read."

// Gate wires policy evaluation, session state, one-time approvals, monitor
// mode, and audit logging into a single check for each tools/call request.
type Gate struct {
	Policy    *policy.Policy
	Store     Store
	Approvals *Approvals
	Audit     *audit.Logger
	Session   string
}

// Result is the outcome of Gate.Check, including the approval ID for
// "afw allow" when one was recorded, and the session state that was checked.
type Result struct {
	Verdict
	ID    string
	State State
}

// Check evaluates c against the session state, policy, and approvals, and
// writes one audit event. Panics inside Decide are not recovered here because
// the proxy owns per-message panic recovery.
func (g *Gate) Check(ctx context.Context, c Call) Result {
	p := g.Policy
	if p == nil {
		p = policy.Default()
	}

	var state State
	var v Verdict
	stateErr := false
	if g.Store == nil {
		stateErr = true
	} else {
		var err error
		state, err = g.Store.Load(ctx)
		if err != nil {
			stateErr = true
		}
	}
	if stateErr {
		v = Verdict{
			Action: Deny,
			Rules:  []string{"session-state"},
			Reason: reasonSessionState,
		}
	} else {
		v = Decide(p, state, c)
	}

	detail := ""
	if slices.Contains(v.Rules, "trifecta") {
		detail = trifectaDetail(state)
	}

	var id string
	if p.Mode == policy.ModeMonitor {
		if v.Action == Deny || v.Action == Ask {
			prefix := "monitor: would deny"
			if v.Action == Ask {
				prefix = "monitor: would ask"
			}
			detail = joinDetail(prefix, detail)
			v.Action = Allow
		}
	} else if (v.Action == Deny || v.Action == Ask) && !stateErr && g.Approvals != nil {
		if ok, err := g.Approvals.Take(g.Session, c, v); err == nil && ok {
			detail = joinDetail("approved by the user", detail)
			v.Action = Allow
		} else if askID, err := g.Approvals.Ask(g.Session, c, v); err == nil {
			id = askID
		}
	}

	if g.Audit != nil {
		_ = g.Audit.Log(audit.Event{
			Session:    g.Session,
			Server:     c.Server,
			Event:      auditEventName(v.Action),
			Tool:       c.Tool.Name,
			Rule:       strings.Join(v.Rules, ","),
			ArgsSHA256: audit.HashArgs(c.Args),
			Detail:     detail,
		})
	}

	return Result{Verdict: v, ID: id, State: state}
}

func auditEventName(a Action) string {
	switch a {
	case Allow:
		return "call.allow"
	case Ask:
		return "call.ask"
	default:
		return "call.deny"
	}
}

func trifectaDetail(s State) string {
	var parts []string
	if len(s.TaintedBy) > 0 {
		ev := s.TaintedBy[0]
		parts = append(parts, fmt.Sprintf("tainted by %s.%s at %s",
			ev.Server, ev.Tool, ev.Time.UTC().Format("15:04:05")))
	}
	if len(s.PrivateBy) > 0 {
		ev := s.PrivateBy[0]
		parts = append(parts, fmt.Sprintf("private by %s.%s at %s",
			ev.Server, ev.Tool, ev.Time.UTC().Format("15:04:05")))
	}
	return strings.Join(parts, "; ")
}

func joinDetail(head, tail string) string {
	if tail == "" {
		return head
	}
	return head + "; " + tail
}
