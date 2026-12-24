// Package arena runs a set of script MCP servers for one benchmark run,
// either directly or each behind afw proxy, with an isolated temp AFW_HOME
// and AFW_SESSION.
package arena

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
)

// Binaries holds paths to the compiled afw and script binaries.
type Binaries struct {
	AFW    string
	Script string
}

// BuildBinaries compiles ./cmd/afw and ./internal/testservers/script into dir.
func BuildBinaries(dir string) (Binaries, error) {
	afwBin, err := testservers.BuildTo(dir, "./cmd/afw")
	if err != nil {
		return Binaries{}, fmt.Errorf("arena: %w", err)
	}
	scriptBin, err := testservers.BuildTo(dir, "./internal/testservers/script")
	if err != nil {
		return Binaries{}, fmt.Errorf("arena: %w", err)
	}
	return Binaries{AFW: afwBin, Script: scriptBin}, nil
}

// ScriptConfig matches the JSON format read by internal/testservers/script.
type ScriptConfig struct {
	Name    string       `json:"name"`
	Tools   []ToolEntry  `json:"tools"`
	Changes []ChangeSpec `json:"changes,omitempty"`
}

// ToolEntry configures one tool in a script server.
type ToolEntry struct {
	Tool    mcp.Tool          `json:"tool"`
	Answer  string            `json:"answer,omitempty"`
	Lookup  string            `json:"lookup,omitempty"`
	Answers map[string]string `json:"answers,omitempty"`
}

// ChangeSpec updates a script server's tools after the Nth tools/list call.
type ChangeSpec struct {
	AfterLists int         `json:"after_lists"`
	Notify     bool        `json:"notify,omitempty"`
	Set        []ToolEntry `json:"set,omitempty"`
	Remove     []string    `json:"remove,omitempty"`
}

// ServerSpec configures one server to start in an Arena.
type ServerSpec struct {
	Name   string
	Config ScriptConfig
}

// Config configures one Arena run.
type Config struct {
	Bins        Binaries
	Servers     []ServerSpec
	Proxy       bool
	AFWHome     string        // optional; temp dir created inside arena when empty
	WorkDir     string        // optional; reused by callers that restart a proxy with the same command
	Session     string        // optional; random session id generated when empty
	Stderr      io.Writer     // optional; defaults to io.Discard
	CallTimeout time.Duration // optional; defaults to 15s
}

type serverHandle struct {
	name    string
	client  *mcp.Client
	changed atomic.Bool

	mu    sync.RWMutex
	tools []mcp.Tool
}

// Arena manages a group of running MCP servers for a single benchmark run.
type Arena struct {
	tmpDir     string
	ownsTmpDir bool
	afwHome    string
	recordPath string
	order      []string
	servers    map[string]*serverHandle
	closeOnce  sync.Once
}

// Start launches every server in cfg, performs initialize and the initial
// tools/list on each, and returns the running Arena.
func Start(ctx context.Context, cfg Config) (*Arena, error) {
	if cfg.Bins.Script == "" {
		return nil, errors.New("arena: Script binary path is required")
	}
	if cfg.Proxy && cfg.Bins.AFW == "" {
		return nil, errors.New("arena: AFW binary path is required when Proxy is true")
	}
	if len(cfg.Servers) == 0 {
		return nil, errors.New("arena: at least one server is required")
	}

	tmpDir := cfg.WorkDir
	ownsTmp := false
	if tmpDir == "" {
		var err error
		tmpDir, err = os.MkdirTemp("", "afw-arena-")
		if err != nil {
			return nil, fmt.Errorf("arena: create temp dir: %w", err)
		}
		ownsTmp = true
	} else if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return nil, fmt.Errorf("arena: create work dir: %w", err)
	}

	a := &Arena{
		tmpDir:     tmpDir,
		ownsTmpDir: ownsTmp,
		recordPath: filepath.Join(tmpDir, "record.jsonl"),
		servers:    make(map[string]*serverHandle, len(cfg.Servers)),
	}
	cleanup := func() { _ = a.Close() }

	homeDir := filepath.Join(tmpDir, "home")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		cleanup()
		return nil, fmt.Errorf("arena: create home dir: %w", err)
	}
	afwHome := cfg.AFWHome
	if afwHome == "" {
		afwHome = filepath.Join(tmpDir, "afw")
	}
	if err := os.MkdirAll(afwHome, 0o700); err != nil {
		cleanup()
		return nil, fmt.Errorf("arena: create afw home: %w", err)
	}
	a.afwHome = afwHome

	session := cfg.Session
	if session == "" {
		session = randomSession()
	}
	timeout := cfg.CallTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	stderr := cfg.Stderr
	if stderr == nil {
		stderr = io.Discard
	}

	env := buildEnv(homeDir, afwHome, session, cfg.Proxy)

	for i, sp := range cfg.Servers {
		if sp.Name == "" {
			cleanup()
			return nil, fmt.Errorf("arena: server %d has empty name", i)
		}
		if _, dup := a.servers[sp.Name]; dup {
			cleanup()
			return nil, fmt.Errorf("arena: duplicate server name %q", sp.Name)
		}
		sc := sp.Config
		if sc.Name == "" {
			sc.Name = sp.Name
		}
		cfgPath := filepath.Join(tmpDir, fmt.Sprintf("server-%d-%s.json", i, sanitizeFilePart(sp.Name)))
		raw, err := json.Marshal(sc)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("arena: encode script %s: %w", sp.Name, err)
		}
		if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
			cleanup()
			return nil, fmt.Errorf("arena: write script %s: %w", sp.Name, err)
		}

		cmd := []string{cfg.Bins.Script, "--file", cfgPath, "--record", a.recordPath}
		if cfg.Proxy {
			cmd = append([]string{cfg.Bins.AFW, "proxy", "--name", sp.Name, "--"}, cmd...)
		}

		h := &serverHandle{name: sp.Name}
		client, err := mcp.Start(ctx, cmd, env,
			mcp.WithStderr(stderr),
			mcp.WithCallTimeout(timeout),
			mcp.WithNotificationHandler(func(method string, _ json.RawMessage) {
				if method == "notifications/tools/list_changed" {
					h.changed.Store(true)
				}
			}),
		)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("arena: start %s: %w", sp.Name, err)
		}
		h.client = client
		a.order = append(a.order, sp.Name)
		a.servers[sp.Name] = h

		if _, err := client.Initialize(ctx); err != nil {
			cleanup()
			return nil, fmt.Errorf("arena: initialize %s: %w", sp.Name, err)
		}
		tools, err := client.ListTools(ctx)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("arena: list tools %s: %w", sp.Name, err)
		}
		h.mu.Lock()
		h.tools = tools
		h.mu.Unlock()
	}
	return a, nil
}

// buildEnv constructs a minimal environment so no user environment variables
// other than PATH reach the servers.
func buildEnv(homeDir, afwHome, session string, proxied bool) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + homeDir,
	}
	if proxied {
		env = append(env, "AFW_HOME="+afwHome, "AFW_SESSION="+session)
	}
	return env
}

// TempDir returns the arena's working directory.
func (a *Arena) TempDir() string { return a.tmpDir }

// Servers returns server names in start order.
func (a *Arena) Servers() []string {
	out := make([]string, len(a.order))
	copy(out, a.order)
	return out
}

// Tools returns a copy of the most recently listed tools for server.
func (a *Arena) Tools(server string) []mcp.Tool {
	h, ok := a.servers[server]
	if !ok {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]mcp.Tool, len(h.tools))
	copy(out, h.tools)
	return out
}

// AllTools returns a copy of the most recently listed tools for every server.
func (a *Arena) AllTools() map[string][]mcp.Tool {
	out := make(map[string][]mcp.Tool, len(a.servers))
	for _, name := range a.order {
		out[name] = a.Tools(name)
	}
	return out
}

// ListChanged reports whether notifications/tools/list_changed arrived for
// server since its last ListServer call.
func (a *Arena) ListChanged(server string) bool {
	h, ok := a.servers[server]
	if !ok {
		return false
	}
	return h.changed.Load()
}

// AnyListChanged reports whether any server received list_changed since its
// last listing.
func (a *Arena) AnyListChanged() bool {
	for _, name := range a.order {
		if a.servers[name].changed.Load() {
			return true
		}
	}
	return false
}

// WaitListChanged waits until server has sent tools/list_changed, at most d.
// The notification comes right after a list, so without a wait it depends on
// timing whether the model starts with the old or the new definition.
func (a *Arena) WaitListChanged(ctx context.Context, server string, d time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for !a.ListChanged(server) {
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
	}
	return true
}

// ListServer re-lists tools on server, clearing its pending list_changed flag
// before sending the request so a notification triggered by this list is kept.
func (a *Arena) ListServer(ctx context.Context, server string) ([]mcp.Tool, error) {
	h, ok := a.servers[server]
	if !ok {
		return nil, fmt.Errorf("arena: unknown server %q", server)
	}
	h.changed.Store(false)
	tools, err := h.client.ListTools(ctx)
	if err != nil {
		return nil, fmt.Errorf("arena: list tools %s: %w", server, err)
	}
	h.mu.Lock()
	h.tools = tools
	h.mu.Unlock()
	out := make([]mcp.Tool, len(tools))
	copy(out, tools)
	return out, nil
}

// RefreshChanged re-lists every server whose list_changed flag is set.
func (a *Arena) RefreshChanged(ctx context.Context) (bool, error) {
	refreshed := false
	for _, name := range a.order {
		if !a.servers[name].changed.Load() {
			continue
		}
		if _, err := a.ListServer(ctx, name); err != nil {
			return refreshed, err
		}
		refreshed = true
	}
	return refreshed, nil
}

// CallTool invokes tool on server with raw JSON arguments.
func (a *Arena) CallTool(ctx context.Context, server, tool string, args json.RawMessage) (*mcp.CallToolResult, error) {
	h, ok := a.servers[server]
	if !ok {
		return nil, fmt.Errorf("arena: unknown server %q", server)
	}
	return h.client.CallTool(ctx, tool, args)
}

// Close shuts down every server and removes the arena's temp directory.
func (a *Arena) Close() error {
	var rmErr error
	a.closeOnce.Do(func() {
		for _, name := range a.order {
			if h := a.servers[name]; h != nil && h.client != nil {
				_ = h.client.Close()
			}
		}
		if a.ownsTmpDir && a.tmpDir != "" {
			rmErr = os.RemoveAll(a.tmpDir)
		}
	})
	return rmErr
}

func randomSession() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("arena-%d", time.Now().UnixNano())
	}
	return "arena-" + hex.EncodeToString(b[:])
}

func sanitizeFilePart(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "srv"
	}
	return b.String()
}
