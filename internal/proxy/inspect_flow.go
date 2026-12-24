package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
)

// FlowConfig configures a FlowInspector.
type FlowConfig struct {
	Server    string
	Command   []string
	Dir       string // working folder of the server
	Policy    *policy.Policy
	Store     flow.Store
	Approvals *flow.Approvals
	Session   string
	Mode      Mode
	Detectors []detect.Detector // nil uses detect.Default()
	Audit     *audit.Logger     // nil discards
	Stderr    io.Writer         // warnings; nil discards
}

// listedToolEntry remembers the last definition and hidden verdict of a tool
// seen in tools/list during this session.
type listedToolEntry struct {
	tool   mcp.Tool
	hidden bool
}

// FlowInspector runs static detectors on tools/list and tools/call responses,
// enforces the flow engine on tools/call requests, and updates the session
// store. It is safe for concurrent use by both pumps.
type FlowInspector struct {
	cfg       FlowConfig
	policy    *policy.Policy
	hideAt    detect.Severity
	detectors []detect.Detector
	labeler   *flow.Labeler
	gate      *flow.Gate
	session   string

	mu    sync.RWMutex
	tools map[string]listedToolEntry
}

// NewFlowInspector validates cfg, copies cfg.Policy with its mode aligned to
// cfg.Mode, and builds the labeler and flow gate.
func NewFlowInspector(cfg FlowConfig) (*FlowInspector, error) {
	if cfg.Server == "" {
		return nil, errors.New("proxy: flow inspector needs a server name")
	}
	if cfg.Mode != Enforce && cfg.Mode != Monitor {
		return nil, fmt.Errorf("proxy: unknown mode %d", cfg.Mode)
	}
	p := clonePolicy(cfg.Policy)
	// Keep Gate and proxy on the exact same mode so they can never disagree.
	if cfg.Mode == Monitor {
		p.Mode = policy.ModeMonitor
	} else {
		p.Mode = policy.ModeEnforce
	}
	if p.Detect.HideAt == "" {
		p.Detect.HideAt = policy.SeverityHigh
	}
	hideAt, err := detect.ParseSeverity(string(p.Detect.HideAt))
	if err != nil {
		return nil, fmt.Errorf("proxy: detect.hide_at: %w", err)
	}
	switch p.OnInjectedOutput {
	case "":
		p.OnInjectedOutput = policy.InjectedOutputTaint
	case policy.InjectedOutputTaint, policy.InjectedOutputBlock:
	default:
		return nil, fmt.Errorf("proxy: on_injected_output must be taint or block, got %q", p.OnInjectedOutput)
	}
	if cfg.Audit == nil {
		cfg.Audit = audit.Discard
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}
	var ds []detect.Detector
	if cfg.Detectors == nil {
		ds = detect.Default()
	} else {
		ds = slices.Clone(cfg.Detectors)
	}
	cfg.Command = slices.Clone(cfg.Command)
	session := defaultSession(cfg.Session)

	labeler, err := flow.NewLabeler(p, map[string][]string{cfg.Server: cfg.Command})
	if err != nil {
		return nil, fmt.Errorf("proxy: flow labeler: %w", err)
	}
	gate := &flow.Gate{
		Policy:    p,
		Store:     cfg.Store,
		Approvals: cfg.Approvals,
		Audit:     cfg.Audit,
		Session:   session,
	}
	return &FlowInspector{
		cfg:       cfg,
		policy:    p,
		hideAt:    hideAt,
		detectors: ds,
		labeler:   labeler,
		gate:      gate,
		session:   session,
		tools:     map[string]listedToolEntry{},
	}, nil
}

// ClientToServer checks every tools/call request against the flow gate and
// drops tools/call notifications in enforce mode.
func (f *FlowInspector) ClientToServer(ctx context.Context, m *jsonrpc.Message) Decision {
	if m.Method != "tools/call" {
		return Decision{}
	}
	if m.Kind() == jsonrpc.Notification {
		// A notification has no id so response checks would never run, yet a
		// server might still execute the tool.
		if f.cfg.Mode == Monitor {
			f.logEvent(audit.Event{
				Event:  "frame.drop",
				Detail: "monitor: tools/call notification without id would be dropped",
			})
			return Decision{}
		}
		f.logEvent(audit.Event{
			Event:  "frame.drop",
			Detail: "tools/call notification without id dropped",
		})
		return DropMessage()
	}
	if m.Kind() != jsonrpc.Request {
		return Decision{}
	}

	var cp mcp.CallToolParams
	if json.Unmarshal(m.Params, &cp) != nil {
		if f.cfg.Mode == Monitor {
			f.logEvent(audit.Event{
				Event:      "call.allow",
				Rule:       "bad-args",
				ArgsSHA256: audit.HashArgs(m.Params),
				Detail:     "monitor: would deny; tools/call params could not be read",
			})
			return Decision{}
		}
		f.logEvent(audit.Event{
			Event:      "call.deny",
			Rule:       "bad-args",
			ArgsSHA256: audit.HashArgs(m.Params),
			Detail:     "tools/call params could not be read",
		})
		return AnswerWith(errorReply(m.ID, codeInvalidParams, "afw: could not read tools/call params, blocked"))
	}

	tool, hidden, unlisted := f.lookupTool(cp.Name)
	call := flow.Call{
		Server:   f.cfg.Server,
		Tool:     tool,
		Labels:   f.labeler.Labels(f.cfg.Server, tool),
		Args:     cp.Arguments,
		Hidden:   hidden,
		Unlisted: unlisted,
		Dir:      f.cfg.Dir,
	}
	res := f.gate.Check(ctx, call)
	if res.Action == flow.Allow {
		return Decision{}
	}
	// Elicitation is T20, so Ask falls back to Deny with the afw allow hint.
	return AnswerWith(denyCallReply(m.ID, res))
}

// ServerToClient scans tools/list responses and hides poisoned tools, and
// scans and marks session state on tools/call responses before forwarding.
func (f *FlowInspector) ServerToClient(ctx context.Context, m *jsonrpc.Message, req *Pending) Decision {
	if req == nil || m.Kind() != jsonrpc.Response {
		return Decision{}
	}
	switch req.Method {
	case "tools/list":
		if m.Error == nil {
			return f.checkList(m)
		}
	case "tools/call":
		return f.checkCallResponse(ctx, m, req.Tool)
	}
	return Decision{}
}

func (f *FlowInspector) lookupTool(name string) (tool mcp.Tool, hidden, unlisted bool) {
	f.mu.RLock()
	entry, ok := f.tools[name]
	f.mu.RUnlock()
	if !ok {
		return mcp.Tool{Name: name}, false, true
	}
	return entry.tool, entry.hidden, false
}

func (f *FlowInspector) logEvent(ev audit.Event) {
	ev.Session = f.session
	ev.Server = f.cfg.Server
	if err := f.cfg.Audit.Log(ev); err != nil {
		fmt.Fprintf(f.cfg.Stderr, "afw: audit: %v\n", err)
	}
}

func (f *FlowInspector) warn(format string, args ...any) {
	fmt.Fprintf(f.cfg.Stderr, "afw: "+format+"\n", args...)
}

// clonePolicy deep-copies p (or returns policy.Default if nil) so later edits
// to the caller's struct cannot race with or alter the inspector.
func clonePolicy(p *policy.Policy) *policy.Policy {
	if p == nil {
		return policy.Default()
	}
	cp := *p
	cp.EgressAllow = slices.Clone(p.EgressAllow)
	cp.Servers = make(map[string]policy.Server, len(p.Servers))
	for name, srv := range p.Servers {
		labels := make(map[string][]string, len(srv.Labels))
		for tool, l := range srv.Labels {
			labels[tool] = slices.Clone(l)
		}
		cp.Servers[name] = policy.Server{Roots: slices.Clone(srv.Roots), Labels: labels}
	}
	return &cp
}
