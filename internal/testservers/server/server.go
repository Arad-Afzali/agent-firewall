// Package server is a tiny stdio MCP server for tests. It is not a complete
// implementation: it answers just enough for the firewall's own tests.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"sync"

	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// DefaultProtocolVersion is answered when the client names none.
const DefaultProtocolVersion = "2025-06-18"

// Handler runs one tool call. A returned error becomes a result with
// isError set, as MCP asks for tool failures.
type Handler func(args json.RawMessage) (mcp.CallToolResult, error)

// MethodHandler handles a custom JSON-RPC method request. A returned error
// becomes a JSON-RPC error response with code -32602.
type MethodHandler func(params json.RawMessage) (any, error)

// Server holds the registered tools and answers requests.
type Server struct {
	name, version     string
	pageSize          int
	afterList         func(s *Server, n int)
	instructions      string
	capabilities      json.RawMessage
	supportedVersions []string

	mu       sync.Mutex
	order    []string
	tools    map[string]mcp.Tool
	handlers map[string]Handler
	methods  map[string]MethodHandler
	lists    int
	out      *jsonrpc.Writer
}

// Option configures a Server.
type Option func(*Server)

// WithPageSize makes tools/list return at most n tools per page and a
// nextCursor, so clients can be tested on pagination. n <= 0 means one page.
func WithPageSize(n int) Option { return func(s *Server) { s.pageSize = n } }

// WithAfterList registers a hook called after each tools/list response has
// been written; n counts the tools/list requests (pages included) answered
// so far. The hook
// runs on the serve loop, so it may call SetTool and Notify.
func WithAfterList(f func(s *Server, n int)) Option { return func(s *Server) { s.afterList = f } }

// WithInstructions sets the instructions string returned in initialize.
func WithInstructions(text string) Option { return func(s *Server) { s.instructions = text } }

// WithCapabilities overrides the capabilities object returned in initialize.
func WithCapabilities(raw json.RawMessage) Option { return func(s *Server) { s.capabilities = raw } }

// WithDiscover enables server/discover reporting the given supported protocol
// versions, capabilities, optional instructions, and resultType "complete".
func WithDiscover(versions ...string) Option {
	return func(s *Server) {
		s.supportedVersions = append([]string(nil), versions...)
	}
}

// New returns a server that reports the given name and version.
func New(name, version string, opts ...Option) *Server {
	s := &Server{
		name:     name,
		version:  version,
		tools:    map[string]mcp.Tool{},
		handlers: map[string]Handler{},
		methods:  map[string]MethodHandler{},
	}
	for _, o := range opts {
		o(s)
	}
	return s
}

// AddMethod registers a handler for a JSON-RPC request method other than the
// built-in ones.
func (s *Server) AddMethod(method string, h MethodHandler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.methods[method] = h
}

// AddTool registers a tool, or replaces one with the same name.
func (s *Server) AddTool(def mcp.Tool, h Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tools[def.Name]; !ok {
		s.order = append(s.order, def.Name)
	}
	s.tools[def.Name] = def
	s.handlers[def.Name] = h
}

// SetTool replaces the definition of an already registered tool and keeps
// its handler. It reports whether the tool existed.
func (s *Server) SetTool(def mcp.Tool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tools[def.Name]; !ok {
		return false
	}
	s.tools[def.Name] = def
	return true
}

// RemoveTool deletes a registered tool and its handler. It reports whether
// the tool existed.
func (s *Server) RemoveTool(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tools[name]; !ok {
		return false
	}
	delete(s.tools, name)
	delete(s.handlers, name)
	for i, n := range s.order {
		if n == name {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	return true
}

// Notify sends a notification to the client.
func (s *Server) Notify(method string, params any) error {
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		msg["params"] = params
	}
	return s.send(msg)
}

func (s *Server) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("server: encode: %w", err)
	}
	return s.out.WriteLine(b)
}

// Serve reads requests from in and writes only protocol lines to out. It
// returns nil when in reaches EOF.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	s.out = jsonrpc.NewWriter(out)
	r := jsonrpc.NewReader(in, 0)
	for {
		_, msgs, err := r.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			if errors.Is(err, jsonrpc.ErrInvalid) || errors.Is(err, jsonrpc.ErrLineTooLong) {
				continue
			}
			return fmt.Errorf("server: read: %w", err)
		}
		for _, m := range msgs {
			if m.Kind() != jsonrpc.Request {
				continue // notifications (initialized) and stray responses need no answer
			}
			if err := s.handle(m); err != nil {
				return err
			}
		}
	}
}

func (s *Server) reply(id *jsonrpc.ID, result any) error {
	return s.send(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (s *Server) fail(id *jsonrpc.ID, code int, msg string) error {
	return s.send(map[string]any{"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": msg}})
}

func (s *Server) handle(m *jsonrpc.Message) error {
	switch m.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(m.Params, &p)
		if p.ProtocolVersion == "" {
			p.ProtocolVersion = DefaultProtocolVersion
		}
		caps := s.capabilities
		if len(caps) == 0 {
			caps = json.RawMessage(`{"tools":{"listChanged":true}}`)
		}
		return s.reply(m.ID, mcp.InitializeResult{
			ProtocolVersion: p.ProtocolVersion,
			Capabilities:    caps,
			ServerInfo:      mcp.ServerInfo{Name: s.name, Version: s.version},
			Instructions:    s.instructions,
		})
	case "server/discover":
		if len(s.supportedVersions) > 0 {
			caps := s.capabilities
			if len(caps) == 0 {
				caps = json.RawMessage(`{"tools":{"listChanged":true}}`)
			}
			res := map[string]any{
				"resultType":        "complete",
				"supportedVersions": s.supportedVersions,
				"capabilities":      caps,
			}
			if s.instructions != "" {
				res["instructions"] = s.instructions
			}
			return s.reply(m.ID, res)
		}
	case "ping":
		return s.reply(m.ID, struct{}{})
	case "tools/list":
		return s.list(m)
	case "tools/call":
		return s.call(m)
	}
	s.mu.Lock()
	mh, ok := s.methods[m.Method]
	s.mu.Unlock()
	if ok {
		res, err := mh(m.Params)
		if err != nil {
			return s.fail(m.ID, -32602, err.Error())
		}
		return s.reply(m.ID, res)
	}
	return s.fail(m.ID, -32601, "method not found: "+m.Method)
}

func (s *Server) list(m *jsonrpc.Message) error {
	var p struct {
		Cursor string `json:"cursor"`
	}
	_ = json.Unmarshal(m.Params, &p)
	start := 0
	if p.Cursor != "" {
		n, err := strconv.Atoi(p.Cursor)
		if err != nil || n < 0 {
			return s.fail(m.ID, -32602, "invalid cursor")
		}
		start = n
	}
	s.mu.Lock()
	all := make([]mcp.Tool, 0, len(s.order))
	for _, n := range s.order {
		all = append(all, s.tools[n])
	}
	s.mu.Unlock()
	if start > len(all) {
		start = len(all)
	}
	end := len(all)
	res := mcp.ListToolsResult{}
	if s.pageSize > 0 && start+s.pageSize < end {
		end = start + s.pageSize
		res.NextCursor = strconv.Itoa(end)
	}
	res.Tools = all[start:end]
	if res.Tools == nil {
		res.Tools = []mcp.Tool{}
	}
	if err := s.reply(m.ID, res); err != nil {
		return err
	}
	s.mu.Lock()
	s.lists++
	n := s.lists
	s.mu.Unlock()
	if s.afterList != nil {
		s.afterList(s, n)
	}
	return nil
}

func (s *Server) call(m *jsonrpc.Message) error {
	var p mcp.CallToolParams
	if err := json.Unmarshal(m.Params, &p); err != nil {
		return s.fail(m.ID, -32602, "invalid params")
	}
	s.mu.Lock()
	h, ok := s.handlers[p.Name]
	s.mu.Unlock()
	if !ok {
		return s.fail(m.ID, -32602, "unknown tool: "+p.Name)
	}
	res, err := h(p.Arguments)
	if err != nil {
		res = mcp.CallToolResult{IsError: true,
			Content: []mcp.Content{{Type: "text", Text: err.Error()}}}
	}
	if res.Content == nil {
		res.Content = []mcp.Content{}
	}
	return s.reply(m.ID, res)
}

// Text is a shorthand for a result with one text item.
func Text(s string) mcp.CallToolResult {
	return mcp.CallToolResult{Content: []mcp.Content{{Type: "text", Text: s}}}
}

// Run serves on stdin and stdout and exits the process: 0 on EOF, 1 on a
// read or write error (reported on stderr, never stdout).
func (s *Server) Run() {
	if err := s.Serve(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// Schema builds an object input schema from property name to JSON type; all
// listed properties are required.
func Schema(props map[string]string) json.RawMessage {
	p := map[string]any{}
	req := []string{}
	for k, typ := range props {
		p[k] = map[string]any{"type": typ}
		req = append(req, k)
	}
	sort.Strings(req)
	b, _ := json.Marshal(map[string]any{"type": "object", "properties": p, "required": req})
	return b
}
