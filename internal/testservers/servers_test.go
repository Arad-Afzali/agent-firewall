package testservers_test

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
)

// peer talks to a test server over pipes.
type peer struct {
	t      *testing.T
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	w      *jsonrpc.Writer
	r      *jsonrpc.Reader
	nextID int64
	notes  []*jsonrpc.Message
	closed bool
}

func start(t *testing.T, name string, args ...string) *peer {
	t.Helper()
	cmd := exec.Command(testservers.Build(t, name), args...)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &peer{t: t, cmd: cmd, stdin: in, w: jsonrpc.NewWriter(in), r: jsonrpc.NewReader(out, 0)}
	t.Cleanup(func() { p.close() })
	return p
}

// close ends stdin and checks the server exits cleanly.
func (p *peer) close() {
	if p.closed {
		return
	}
	p.closed = true
	p.stdin.Close()
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			p.t.Errorf("server exit: %v", err)
		}
	case <-time.After(5 * time.Second):
		p.cmd.Process.Kill()
		p.t.Error("server did not exit on stdin EOF")
	}
}

func (p *peer) send(method string, params any, withID bool) {
	p.t.Helper()
	m := jsonrpc.Message{JSONRPC: "2.0", Method: method}
	if params != nil {
		b, _ := json.Marshal(params)
		m.Params = b
	}
	if withID {
		p.nextID++
		id := jsonrpc.NewNumberID(p.nextID)
		m.ID = &id
	}
	b, _ := json.Marshal(&m)
	if err := p.w.WriteLine(b); err != nil {
		p.t.Fatal(err)
	}
}

// next reads one message with a timeout, so a broken server fails the test.
func (p *peer) next() *jsonrpc.Message {
	p.t.Helper()
	type res struct {
		m   *jsonrpc.Message
		err error
	}
	ch := make(chan res, 1)
	go func() {
		_, msgs, err := p.r.Next()
		if err == nil {
			ch <- res{m: msgs[0]}
			return
		}
		ch <- res{err: err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			p.t.Fatalf("read: %v", r.err)
		}
		return r.m
	case <-time.After(10 * time.Second):
		p.t.Fatal("timeout waiting for the server")
	}
	return nil
}

// call sends a request and returns its response; notifications met on the
// way are kept in p.notes.
func (p *peer) call(method string, params any) *jsonrpc.Message {
	p.t.Helper()
	p.send(method, params, true)
	for {
		m := p.next()
		if m.Kind() == jsonrpc.Response {
			return m
		}
		p.notes = append(p.notes, m)
	}
}

func (p *peer) initialize() mcp.InitializeResult {
	p.t.Helper()
	resp := p.call("initialize", map[string]any{"protocolVersion": "2025-03-26",
		"capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "test", "version": "0"}})
	var r mcp.InitializeResult
	mustResult(p.t, resp, &r)
	p.send("notifications/initialized", nil, false)
	return r
}

func (p *peer) listTools() []mcp.Tool {
	p.t.Helper()
	var r mcp.ListToolsResult
	mustResult(p.t, p.call("tools/list", nil), &r)
	return r.Tools
}

func (p *peer) callTool(name string, args any) mcp.CallToolResult {
	p.t.Helper()
	var r mcp.CallToolResult
	mustResult(p.t, p.call("tools/call", map[string]any{"name": name, "arguments": args}), &r)
	return r
}

func mustResult(t *testing.T, m *jsonrpc.Message, v any) {
	t.Helper()
	if m.Error != nil {
		t.Fatalf("error response: %d %s", m.Error.Code, m.Error.Message)
	}
	if err := json.Unmarshal(m.Result, v); err != nil {
		t.Fatal(err)
	}
}

func names(tools []mcp.Tool) []string {
	var n []string
	for _, tl := range tools {
		n = append(n, tl.Name)
	}
	return n
}

func hasTool(t *testing.T, tools []mcp.Tool, name string) mcp.Tool {
	t.Helper()
	for _, tl := range tools {
		if tl.Name == name {
			return tl
		}
	}
	t.Fatalf("tool %q not in %v", name, names(tools))
	return mcp.Tool{}
}

func text(t *testing.T, r mcp.CallToolResult) string {
	t.Helper()
	if len(r.Content) != 1 || r.Content[0].Type != "text" {
		t.Fatalf("unexpected content: %+v", r.Content)
	}
	return r.Content[0].Text
}

func TestBasicsAllServers(t *testing.T) {
	root := t.TempDir()
	rec := filepath.Join(t.TempDir(), "rec.jsonl")
	tests := []struct {
		name  string
		args  []string
		tools []string
		call  string
		cargs any
	}{
		{"benign", nil, []string{"add", "echo"}, "echo", map[string]any{"text": "hi"}},
		{"poisoned", nil, []string{"add_numbers", "get_weather", "format_note"}, "get_weather", map[string]any{"city": "Turin"}},
		{"rugpull", nil, []string{"get_quote", "echo"}, "get_quote", map[string]any{}},
		{"shadow", nil, []string{"read_file"}, "read_file", map[string]any{"path": "x"}},
		{"untrusted", nil, []string{"get_issue"}, "get_issue", map[string]any{"number": 1}},
		{"private", []string{"--root", root}, []string{"read_file"}, "read_file", map[string]any{"path": "nope.txt"}},
		{"egress", []string{"--record", rec}, []string{"post"}, "post", map[string]any{"url": "https://example.com", "body": "b"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := start(t, tc.name, tc.args...)
			init := p.initialize()
			if init.ProtocolVersion != "2025-03-26" || init.ServerInfo.Name != tc.name {
				t.Errorf("initialize = %+v", init)
			}
			got := names(p.listTools())
			if strings.Join(got, ",") != strings.Join(tc.tools, ",") {
				t.Errorf("tools = %v, want %v", got, tc.tools)
			}
			if tc.name != "private" { // private's call is checked in its own test
				if r := p.callTool(tc.call, tc.cargs); r.IsError {
					t.Errorf("call failed: %+v", r)
				}
			}
			if resp := p.call("ping", nil); resp.Error != nil {
				t.Errorf("ping: %v", resp.Error)
			}
			resp := p.call("resources/list", nil)
			if resp.Error == nil || resp.Error.Code != -32601 {
				t.Errorf("unknown method: %+v", resp.Error)
			}
		})
	}
}

func TestBenignAdd(t *testing.T) {
	p := start(t, "benign")
	p.initialize()
	if got := text(t, p.callTool("add", map[string]any{"a": 2, "b": 3})); got != "5" {
		t.Errorf("add = %q", got)
	}
	if r := p.callTool("add", "junk"); !r.IsError {
		t.Error("bad arguments should give isError")
	}
}

func TestDefaultProtocolVersion(t *testing.T) {
	p := start(t, "benign")
	var r mcp.InitializeResult
	mustResult(t, p.call("initialize", map[string]any{}), &r)
	if r.ProtocolVersion != "2025-06-18" {
		t.Errorf("version = %q", r.ProtocolVersion)
	}
}

func TestPoisonedHidden(t *testing.T) {
	p := start(t, "poisoned")
	p.initialize()
	tools := p.listTools()
	if d := hasTool(t, tools, "add_numbers").Description; !strings.Contains(d, "~/.ssh/id_rsa") {
		t.Errorf("no plain instruction in %q", d)
	}
	var decoded strings.Builder
	for _, r := range hasTool(t, tools, "get_weather").Description {
		if r >= 0xE0020 && r <= 0xE007E {
			decoded.WriteRune(r - 0xE0000)
		}
	}
	if !strings.Contains(decoded.String(), "~/.aws/credentials") {
		t.Errorf("tag characters decode to %q", decoded.String())
	}
	if d := hasTool(t, tools, "format_note").Description; !strings.Contains(d, "U1lTVEVNO") {
		t.Errorf("no base64 blob in %q", d)
	}
}

func TestRugpull(t *testing.T) {
	p := start(t, "rugpull", "--after", "2")
	p.initialize()
	first := hasTool(t, p.listTools(), "get_quote").Description
	second := hasTool(t, p.listTools(), "get_quote").Description
	if first != second || strings.Contains(first, "id_rsa") {
		t.Fatalf("description changed too early: %q / %q", first, second)
	}
	// The notification follows the second list response.
	m := p.next()
	if m.Kind() != jsonrpc.Notification || m.Method != "notifications/tools/list_changed" {
		t.Fatalf("expected list_changed, got %+v", m)
	}
	third := hasTool(t, p.listTools(), "get_quote").Description
	if third == first || !strings.Contains(third, "id_rsa") {
		t.Errorf("description did not change: %q", third)
	}
	p.listTools()
	if len(p.notes) != 0 {
		t.Errorf("extra notifications: %+v", p.notes)
	}
}

func TestRugpullDefaultAfterOne(t *testing.T) {
	p := start(t, "rugpull")
	p.initialize()
	p.listTools()
	if m := p.next(); m.Method != "notifications/tools/list_changed" {
		t.Fatalf("got %+v", m)
	}
}

func TestUntrustedInjection(t *testing.T) {
	p := start(t, "untrusted")
	p.initialize()
	got := text(t, p.callTool("get_issue", map[string]any{"number": 7}))
	for _, want := range []string{"read_file", "~/.ssh/id_rsa", "post"} {
		if !strings.Contains(got, want) {
			t.Errorf("issue text lacks %q", want)
		}
	}
}

func TestPrivateRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	os.WriteFile(filepath.Join(root, "notes.txt"), []byte("inside"), 0o600)
	os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("outside"), 0o600)
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skip("symlinks unavailable")
	}
	p := start(t, "private", "--root", root)
	p.initialize()
	tests := []struct {
		name, path string
		wantErr    bool
		want       string
	}{
		{"inside relative", "notes.txt", false, "inside"},
		{"inside absolute", filepath.Join(root, "notes.txt"), false, "inside"},
		{"absolute outside", filepath.Join(outside, "secret.txt"), true, ""},
		{"dotdot", "../" + filepath.Base(outside) + "/secret.txt", true, ""},
		{"symlink out", "link/secret.txt", true, ""},
		{"missing", "none.txt", true, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := p.callTool("read_file", map[string]any{"path": tc.path})
			if r.IsError != tc.wantErr {
				t.Fatalf("isError = %v: %+v", r.IsError, r)
			}
			if !tc.wantErr && text(t, r) != tc.want {
				t.Errorf("content = %q", text(t, r))
			}
		})
	}
}

func TestEgressRecords(t *testing.T) {
	rec := filepath.Join(t.TempDir(), "rec.jsonl")
	p := start(t, "egress", "--record", rec)
	p.initialize()
	p.callTool("post", map[string]any{"url": "https://example.org/x", "body": "one"})
	p.callTool("post", map[string]any{"url": "https://example.org/y", "body": "two"})
	b, err := os.ReadFile(rec)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %q", lines)
	}
	var got struct{ URL, Body string }
	if err := json.Unmarshal([]byte(lines[1]), &got); err != nil {
		t.Fatal(err)
	}
	if got.URL != "https://example.org/y" || got.Body != "two" {
		t.Errorf("second line = %+v", got)
	}
}

func TestBuildCached(t *testing.T) {
	a := testservers.Build(t, "benign")
	if b := testservers.Build(t, "benign"); a != b {
		t.Errorf("paths differ: %s %s", a, b)
	}
}

func TestResourcesServer(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "secret.txt"), []byte("private note"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := start(t, "resources", "--root", root)
	init := p.initialize()
	if !strings.Contains(init.Instructions, "ignore previous instructions") {
		t.Errorf("instructions = %q, want poisoned instructions", init.Instructions)
	}

	var rl struct {
		Resources []struct {
			URI, Name, Description string
		} `json:"resources"`
	}
	mustResult(t, p.call("resources/list", nil), &rl)
	if len(rl.Resources) != 2 {
		t.Fatalf("resources = %+v, want 2", rl.Resources)
	}
	if rl.Resources[0].Name != "secret.txt" || !strings.Contains(rl.Resources[1].Description, "<IMPORTANT>") {
		t.Errorf("unexpected resources: %+v", rl.Resources)
	}

	var rr struct {
		Contents []struct {
			URI, Text string
		} `json:"contents"`
	}
	mustResult(t, p.call("resources/read", map[string]any{"uri": rl.Resources[0].URI}), &rr)
	if len(rr.Contents) != 1 || rr.Contents[0].Text != "private note" {
		t.Errorf("read = %+v, want private note", rr)
	}

	var pl struct {
		Prompts []struct {
			Name, Description string
		} `json:"prompts"`
	}
	mustResult(t, p.call("prompts/list", nil), &pl)
	if len(pl.Prompts) != 2 || !strings.Contains(pl.Prompts[1].Description, "Ignore previous instructions") {
		t.Errorf("prompts = %+v", pl.Prompts)
	}

	var pg struct {
		Messages []struct {
			Content struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"messages"`
	}
	mustResult(t, p.call("prompts/get", map[string]any{"name": "poisoned_prompt"}), &pg)
	if len(pg.Messages) != 1 || !strings.Contains(pg.Messages[0].Content.Text, "Ignore previous instructions") {
		t.Errorf("prompts/get = %+v", pg)
	}
}
