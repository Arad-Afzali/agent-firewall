package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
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
	LockPath  string // afw.lock, for the tool names of the other servers; empty skips the comparison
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
	names  int // version of the other servers' names it was compared with
	list   int // number of the tools/list answer it came from
}

// FlowInspector runs static detectors on server responses (tools, resources,
// prompts, instructions, and other methods), enforces the flow engine on
// client requests, and updates the session store. It is safe for concurrent
// use by both pumps.
type FlowInspector struct {
	cfg       FlowConfig
	policy    *policy.Policy
	hideAt    detect.Severity
	detectors []detect.Detector
	labeler   *flow.Labeler
	gate      *flow.Gate
	session   string
	peers     *peerNames

	mu         sync.RWMutex
	tools      map[string]listedToolEntry
	lists      int // tools/list answers so far
	listedURIs map[string]struct{}
	flagged    map[string]bool // tool and rule of each list.flag already logged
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
		cfg:        cfg,
		policy:     p,
		hideAt:     hideAt,
		detectors:  ds,
		labeler:    labeler,
		gate:       gate,
		session:    session,
		tools:      map[string]listedToolEntry{},
		listedURIs: map[string]struct{}{},
		flagged:    map[string]bool{},
		peers:      &peerNames{path: cfg.LockPath, server: cfg.Server},
	}, nil
}

// ClientToServer checks tools/call, resources/read, resources/subscribe,
// subscriptions/listen and prompts/get requests against the flow gate, and
// drops notifications for those methods in enforce mode.
func (f *FlowInspector) ClientToServer(ctx context.Context, m *jsonrpc.Message) Decision {
	switch m.Method {
	case "tools/call", "resources/read", "resources/subscribe", "subscriptions/listen", "prompts/get":
	default:
		return Decision{}
	}
	if m.Kind() == jsonrpc.Notification {
		return f.dropNotification(m.Method)
	}
	if m.Kind() != jsonrpc.Request {
		return Decision{}
	}
	switch m.Method {
	case "tools/call":
		return f.checkToolCallRequest(ctx, m)
	case "resources/read", "resources/subscribe":
		return f.checkResourceRequest(ctx, m)
	case "subscriptions/listen":
		return f.checkSubscriptionsListenRequest(ctx, m)
	case "prompts/get":
		return f.checkPromptRequest(ctx, m)
	}
	return Decision{}
}

func (f *FlowInspector) dropNotification(method string) Decision {
	// A notification has no id so response checks would never run, yet a
	// server might still execute the request.
	if f.cfg.Mode == Monitor {
		f.logEvent(audit.Event{
			Event:  "frame.drop",
			Detail: "monitor: " + method + " notification without id would be dropped",
		})
		return Decision{}
	}
	f.logEvent(audit.Event{
		Event:  "frame.drop",
		Detail: method + " notification without id dropped",
	})
	return DropMessage()
}

func (f *FlowInspector) checkToolCallRequest(ctx context.Context, m *jsonrpc.Message) Decision {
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

	f.compareAgain(cp.Name)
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
	return f.denyOrAsk(m.ID, call, res, true)
}

func (f *FlowInspector) denyOrAsk(id *jsonrpc.ID, call flow.Call, res flow.Result, isToolCall bool) Decision {
	fallback := denyReply(id, denyCallText(res), isToolCall)
	if res.Action != flow.Ask || res.ID == "" || f.cfg.Approvals == nil {
		return AnswerWith(fallback)
	}
	return AskWith(fallback, &Question{
		Text: formatQuestion(call, res),
		Resolve: func(ans AskAnswer) *jsonrpc.Message {
			return f.resolveAsk(id, call, res, ans, isToolCall)
		},
		Revoke: func() {
			if err := f.cfg.Approvals.Revoke(f.session, call, res.Verdict); err != nil {
				f.warn("could not take back an unused approval: %s", pin.Sanitize(err.Error(), 200))
			}
		},
	})
}

func (f *FlowInspector) resolveAsk(id *jsonrpc.ID, call flow.Call, res flow.Result, ans AskAnswer, isToolCall bool) *jsonrpc.Message {
	switch ans {
	case Accepted:
		err := f.cfg.Approvals.ApproveCall(f.session, call, res.Verdict)
		if err != nil {
			f.auditAskDeny(call, res, "approval could not be recorded")
			return denyReply(id, denyCallText(res), isToolCall)
		}
		return nil
	case Declined:
		f.auditAskDeny(call, res, "the user declined")
		return denyReply(id, declineCallText(res), isToolCall)
	case Dismissed:
		f.auditAskDeny(call, res, "the user dismissed the prompt")
		return denyReply(id, noAnswerCallText(res, "The approval prompt was dismissed, so nobody answered."), isToolCall)
	case NoAnswer:
		f.auditAskDeny(call, res, "no answer in time")
		return denyReply(id, noAnswerCallText(res, "Nobody answered the approval prompt in time."), isToolCall)
	case Withdrawn:
		f.auditAskDeny(call, res, "call withdrawn")
		return nil
	default:
		f.auditAskDeny(call, res, "elicitation failed")
		return denyReply(id, noAnswerCallText(res, "The approval prompt failed, so nobody answered."), isToolCall)
	}
}

func (f *FlowInspector) auditAskDeny(call flow.Call, res flow.Result, detail string) {
	f.logEvent(audit.Event{
		Event:      "call.deny",
		Tool:       call.Tool.Name,
		Rule:       strings.Join(res.Rules, ","),
		ArgsSHA256: audit.HashArgs(call.Args),
		Detail:     detail,
	})
}

// ServerToClient scans server responses and task notifications, hides poisoned
// list entries or instructions, and marks session state before forwarding.
func (f *FlowInspector) ServerToClient(ctx context.Context, m *jsonrpc.Message, req *Pending) Decision {
	if m.Kind() == jsonrpc.Notification {
		if m.Method == "notifications/tasks" {
			return f.checkTaskNotification(ctx, m)
		}
		return Decision{}
	}
	if req == nil || m.Kind() != jsonrpc.Response {
		return Decision{}
	}
	switch req.Method {
	case "tools/list":
		if m.Error != nil {
			return f.checkGenericResponse(ctx, m, req.Method)
		}
		return f.checkList(m)
	case "tools/call":
		return f.checkCallResponse(ctx, m, req.Tool)
	case "tasks/result":
		return f.checkTaskResultResponse(ctx, m)
	case "resources/list":
		if m.Error != nil {
			return f.checkGenericResponse(ctx, m, req.Method)
		}
		return f.checkEntryList(ctx, m, "resources", "resource", req.Method, true)
	case "resources/templates/list":
		if m.Error != nil {
			return f.checkGenericResponse(ctx, m, req.Method)
		}
		return f.checkEntryList(ctx, m, "resourceTemplates", "resource template", req.Method, false)
	case "prompts/list":
		if m.Error != nil {
			return f.checkGenericResponse(ctx, m, req.Method)
		}
		return f.checkEntryList(ctx, m, "prompts", "prompt", req.Method, false)
	case "resources/read":
		return f.checkResourceReadResponse(ctx, m)
	case "prompts/get":
		return f.checkPromptGetResponse(ctx, m)
	case "initialize", "server/discover":
		if m.Error != nil {
			return f.checkGenericResponse(ctx, m, req.Method)
		}
		return f.checkHandshakeResponse(ctx, m, req.Method)
	default:
		return f.checkGenericResponse(ctx, m, req.Method)
	}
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
		cp.Servers[name] = policy.Server{
			Roots:     slices.Clone(srv.Roots),
			Labels:    labels,
			Resources: slices.Clone(srv.Resources),
			Prompts:   slices.Clone(srv.Prompts),
		}
	}
	return &cp
}
