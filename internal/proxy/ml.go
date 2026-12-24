package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"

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
	Session       string // audit session id; empty uses the process id
	Client        detect.MLScorer
	Threshold     float64              // 0 uses detect.DefaultMLThreshold (0.9)
	OnSidecarDown detect.OnSidecarDown // "" uses detect.SidecarWarn
	Audit         *audit.Logger        // nil discards
	Stderr        io.Writer            // warnings; nil discards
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
	session := defaultSession(cfg.Session)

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

// MLInspector runs AFW-D010 over tools/call text outputs and logs what it
// flags. It does not look at tools/list: on tool descriptions the models tried
// flag too many ordinary tools (ARCHITECTURE section 12). When the sidecar is
// unavailable, it logs sidecar.down once.
type MLInspector struct {
	cfg      MLConfig
	detector *detect.MLDetector
	session  string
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
		session:  defaultSession(cfg.Session),
	}, nil
}

// ClientToServer forwards everything: AFW-D010 only looks at tool outputs.
func (m *MLInspector) ClientToServer(context.Context, *jsonrpc.Message) Decision {
	return Decision{}
}

// ServerToClient checks tools/call responses with AFW-D010.
func (m *MLInspector) ServerToClient(ctx context.Context, msg *jsonrpc.Message, req *Pending) Decision {
	if req != nil && req.Method == "tools/call" && msg.Kind() == jsonrpc.Response && msg.Error == nil {
		m.checkToolOutput(ctx, msg, req.Tool)
	}
	return Decision{}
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

func (m *MLInspector) logEvent(ev audit.Event) {
	ev.Session = m.session
	ev.Server = m.cfg.Server
	if err := m.cfg.Audit.Log(ev); err != nil {
		fmt.Fprintf(m.cfg.Stderr, "afw: audit: %v\n", err)
	}
}
