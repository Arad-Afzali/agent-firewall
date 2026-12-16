package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
)

// MLConfig configures optional ML prompt-injection detection (AFW-D010) and
// its degraded mode in the proxy (ARCHITECTURE section 10 and section 12).
type MLConfig struct {
	Server        string
	Client        detect.MLScorer
	Threshold     float64              // 0 uses detect.DefaultMLThreshold (0.9)
	OnSidecarDown detect.OnSidecarDown // "" uses detect.SidecarWarn
	Mode          Mode
	Audit         *audit.Logger // nil discards
	Stderr        io.Writer     // warnings; nil discards
}

// NewMLDetector builds an AFW-D010 detector whose OnDown hook logs
// sidecar.down once to cfg.Audit and prints one warning line to cfg.Stderr.
func NewMLDetector(cfg MLConfig) (*detect.MLDetector, error) {
	if cfg.Audit == nil {
		cfg.Audit = audit.Discard
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}
	onDownPolicy := cfg.OnSidecarDown
	if onDownPolicy == "" {
		onDownPolicy = detect.SidecarWarn
	}
	session := strconv.Itoa(os.Getpid())

	return detect.NewML(detect.MLConfig{
		Scorer:        cfg.Client,
		Threshold:     cfg.Threshold,
		OnSidecarDown: onDownPolicy,
		OnDown: func(err error) {
			action := "continuing with static rules only"
			if onDownPolicy == detect.SidecarDeny {
				action = "failing closed (on_sidecar_down=deny)"
			}
			detail := fmt.Sprintf("%s: %s", action, pin.Sanitize(err.Error(), 200))
			if logErr := cfg.Audit.Log(audit.Event{
				Session: session,
				Server:  cfg.Server,
				Event:   "sidecar.down",
				Rule:    "AFW-D010",
				Detail:  detail,
			}); logErr != nil {
				fmt.Fprintf(cfg.Stderr, "afw: audit: %v\n", logErr)
			}
			fmt.Fprintf(cfg.Stderr, "afw: warning: scoring sidecar unavailable for %s, %s\n",
				strconv.Quote(pin.Sanitize(cfg.Server, 80)), action)
		},
	})
}

// MLInspector runs AFW-D010 over tools/list results (hiding tools that trigger
// it and blocking subsequent tools/call requests for hidden tools) and scans
// tools/call text outputs. When the sidecar is unavailable, it logs
// sidecar.down once and degrades per ml.on_sidecar_down (warn or deny).
type MLInspector struct {
	cfg      MLConfig
	detector *detect.MLDetector
	session  string

	mu     sync.Mutex
	hidden map[string]string // tool name -> finding message
}

// NewMLInspector validates cfg and returns an Inspector backed by AFW-D010.
func NewMLInspector(cfg MLConfig) (*MLInspector, error) {
	if cfg.Client == nil {
		return nil, errors.New("proxy: ML inspector requires a non-nil Client")
	}
	if cfg.Audit == nil {
		cfg.Audit = audit.Discard
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}
	det, err := NewMLDetector(cfg)
	if err != nil {
		return nil, err
	}
	return &MLInspector{
		cfg:      cfg,
		detector: det,
		session:  strconv.Itoa(os.Getpid()),
		hidden:   make(map[string]string),
	}, nil
}

// ClientToServer denies tools/call requests for tools hidden by AFW-D010.
func (m *MLInspector) ClientToServer(_ context.Context, msg *jsonrpc.Message) Decision {
	if msg.Kind() != jsonrpc.Request || msg.Method != "tools/call" {
		return Decision{}
	}
	var cp mcp.CallToolParams
	if json.Unmarshal(msg.Params, &cp) != nil {
		if m.cfg.Mode == Monitor {
			return Decision{}
		}
		return AnswerWith(errorReply(msg.ID, codeInvalidParams, "afw: could not read tools/call params, blocked"))
	}

	m.mu.Lock()
	reason, blocked := m.hidden[cp.Name]
	m.mu.Unlock()
	if !blocked {
		return Decision{}
	}

	detail := "call to tool hidden by AFW-D010: " + pin.Sanitize(reason, 200)
	if m.cfg.Mode == Monitor {
		m.logEvent(audit.Event{
			Event:      "call.deny",
			Tool:       cp.Name,
			Rule:       "hidden-tool",
			ArgsSHA256: audit.HashArgs(msg.Params),
			Detail:     detail + "; monitor mode, forwarded",
		})
		return Decision{}
	}
	m.logEvent(audit.Event{
		Event:      "call.deny",
		Tool:       cp.Name,
		Rule:       "hidden-tool",
		ArgsSHA256: audit.HashArgs(msg.Params),
		Detail:     detail,
	})
	return AnswerWith(m.hiddenReply(msg.ID, cp.Name))
}

// ServerToClient checks tools/list and tools/call responses with AFW-D010.
func (m *MLInspector) ServerToClient(ctx context.Context, msg *jsonrpc.Message, req *Pending) Decision {
	if req == nil || msg.Kind() != jsonrpc.Response || msg.Error != nil {
		return Decision{}
	}
	switch req.Method {
	case "tools/list":
		return m.checkToolList(ctx, msg)
	case "tools/call":
		m.checkToolOutput(ctx, msg, req.Tool)
	}
	return Decision{}
}

func (m *MLInspector) checkToolList(ctx context.Context, msg *jsonrpc.Message) Decision {
	rest, raws, tools, err := splitList(msg.Result)
	if err != nil {
		if m.cfg.Mode == Monitor {
			return Decision{}
		}
		return ReplaceWith(errorReply(msg.ID, codeInternal, "afw: could not check the tool list, blocked"))
	}

	hide := make(map[int]detect.Finding)
	for i, tool := range tools {
		findings := m.detector.CheckToolContext(ctx, m.cfg.Server, tool)
		if len(findings) > 0 {
			hide[i] = findings[0]
		}
	}

	verb := "hidden"
	if m.cfg.Mode == Monitor {
		verb = "would be hidden"
	}

	m.mu.Lock()
	for i, tool := range tools {
		if f, blocked := hide[i]; blocked {
			m.hidden[tool.Name] = f.Message
			m.logEvent(audit.Event{
				Event:    "list.hide",
				Tool:     tool.Name,
				Rule:     f.Rule,
				Evidence: f.Evidence,
				Detail:   fmt.Sprintf("high: %s (%s)", f.Message, verb),
			})
			fmt.Fprintf(m.cfg.Stderr, "afw: tool %s of %s %s by %s (%s)\n",
				strconv.Quote(pin.Sanitize(tool.Name, 80)),
				strconv.Quote(pin.Sanitize(m.cfg.Server, 80)),
				verb, f.Rule, pin.Sanitize(f.Evidence, 80))
		} else {
			delete(m.hidden, tool.Name)
		}
	}
	m.mu.Unlock()

	if m.cfg.Mode == Monitor || len(hide) == 0 {
		return Decision{}
	}

	kept := make([]json.RawMessage, 0, len(raws)-len(hide))
	for i, raw := range raws {
		if _, blocked := hide[i]; !blocked {
			kept = append(kept, raw)
		}
	}
	rest["tools"], _ = json.Marshal(kept)
	res, err := json.Marshal(rest)
	if err != nil {
		return ReplaceWith(errorReply(msg.ID, codeInternal, "afw: could not rewrite the tool list"))
	}
	return ReplaceWith(&jsonrpc.Message{JSONRPC: msg.JSONRPC, ID: msg.ID, Result: res})
}

func (m *MLInspector) checkToolOutput(ctx context.Context, msg *jsonrpc.Message, tool string) {
	var res mcp.CallToolResult
	if json.Unmarshal(msg.Result, &res) != nil {
		return
	}
	detect.WalkResult(res, func(field, text string) {
		for _, f := range m.detector.CheckTextContext(ctx, m.cfg.Server, tool, field, text) {
			m.logEvent(audit.Event{
				Event:    "output.flag",
				Tool:     tool,
				Rule:     f.Rule,
				Evidence: f.Evidence,
				Detail:   fmt.Sprintf("field %s: %s", field, f.Message),
			})
		}
	})
}

func (m *MLInspector) hiddenReply(id *jsonrpc.ID, tool string) *jsonrpc.Message {
	t := strconv.Quote(pin.Sanitize(tool, 80))
	text := fmt.Sprintf("Blocked by afw (hidden-tool): the tool %s was hidden by AFW-D010. Tell the user.", t)
	res, _ := json.Marshal(mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{{Type: "text", Text: text}},
	})
	return &jsonrpc.Message{JSONRPC: "2.0", ID: id, Result: res}
}

func (m *MLInspector) logEvent(ev audit.Event) {
	ev.Session = m.session
	ev.Server = m.cfg.Server
	if err := m.cfg.Audit.Log(ev); err != nil {
		fmt.Fprintf(m.cfg.Stderr, "afw: audit: %v\n", err)
	}
}
