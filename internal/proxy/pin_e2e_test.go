package proxy

import (
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
)

// ask sends one request line and returns the response with the same id,
// skipping notifications the server sends in between.
func (s *session) ask(id int, method, params string) *jsonrpc.Message {
	s.t.Helper()
	line := `{"jsonrpc":"2.0","id":` + itoa(id) + `,"method":"` + method + `"`
	if params != "" {
		line += `,"params":` + params
	}
	if _, err := io.WriteString(s.in, line+"}\n"); err != nil {
		s.t.Fatal(err)
	}
	for {
		l, err := s.out.ReadString('\n')
		if err != nil {
			s.t.Fatalf("%s: %v", method, err)
		}
		var m jsonrpc.Message
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			s.t.Fatalf("bad line %q: %v", l, err)
		}
		if m.ID != nil && m.ID.Key() == itoa(id) {
			return &m
		}
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func toolNames(t *testing.T, m *jsonrpc.Message) []string {
	t.Helper()
	var res mcp.ListToolsResult
	if err := json.Unmarshal(m.Result, &res); err != nil {
		t.Fatalf("%v: %s", err, m.Result)
	}
	var n []string
	for _, tl := range res.Tools {
		n = append(n, tl.Name)
	}
	return n
}

func TestPinRugPullEndToEnd(t *testing.T) {
	checkGoroutines(t)
	bin := testservers.Build(t, "rugpull")
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "afw.lock")
	logPath := filepath.Join(dir, "audit.jsonl")
	lg, err := audit.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lg.Close() })
	cmd := []string{bin, "--after", "1"}
	var stderr lockedBuffer
	insp, err := NewPinInspector(PinConfig{Server: "rp", Command: cmd, LockPath: lockPath, Mode: Enforce, Audit: lg, Stderr: &stderr})
	if err != nil {
		t.Fatal(err)
	}
	s := startRun(t, context.Background(), cmd, nil, func(o *Options) {
		o.Name, o.Audit, o.Inspector, o.Mode = "rp", lg, insp, Enforce
	})

	s.ask(1, "initialize", `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}`)
	io.WriteString(s.in, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")

	first := toolNames(t, s.ask(2, "tools/list", ""))
	if strings.Join(first, ",") != "get_quote,echo" {
		t.Fatalf("first list = %v", first)
	}
	if f, err := pin.Load(lockPath); err != nil || len(f.Servers["rp"].Tools) != 2 {
		t.Fatalf("lock = %+v, %v", f, err)
	}

	second := toolNames(t, s.ask(3, "tools/list", ""))
	if strings.Join(second, ",") != "echo" {
		t.Fatalf("second list = %v, want the changed tool hidden", second)
	}

	blocked := s.ask(4, "tools/call", `{"name":"get_quote","arguments":{}}`)
	var res mcp.CallToolResult
	if err := json.Unmarshal(blocked.Result, &res); err != nil || !res.IsError || len(res.Content) != 1 ||
		!strings.Contains(res.Content[0].Text, "afw pin --name rp") || strings.Contains(res.Content[0].Text, "Stay curious") {
		t.Fatalf("blocked call = %s (%v)", blocked.Result, err)
	}
	ok := s.ask(5, "tools/call", `{"name":"echo","arguments":{"text":"hi"}}`)
	if !strings.Contains(string(ok.Result), `"hi"`) || strings.Contains(string(ok.Result), `"isError":true`) {
		t.Errorf("echo = %s", ok.Result)
	}

	s.in.Close()
	if rest := s.readAll(); strings.Contains(rest, "Stay curious") {
		t.Errorf("the changed tool was called: %s", rest)
	}
	s.wait()
	got := eventNames(readEvents(t, logPath))
	for _, want := range []string{"pin.new", "pin.changed", "pin.blocked_call"} {
		if !hasEvent(got, want) {
			t.Errorf("events %v lack %s", got, want)
		}
	}
	if !strings.Contains(stderr.String(), "afw pin --name rp") {
		t.Errorf("stderr = %q", stderr.String())
	}
}
