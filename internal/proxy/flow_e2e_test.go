package proxy

import (
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
)

func buildFullChain(t *testing.T, name string, cmd []string, dir string, lg *audit.Logger, stderr io.Writer) Inspector {
	t.Helper()
	pi, err := NewPinInspector(PinConfig{
		Server: name, Session: "s-chain", Command: cmd,
		LockPath: filepath.Join(dir, "afw.lock"), Mode: Enforce, Audit: lg, Stderr: stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err := flow.NewFileStore(filepath.Join(dir, "sessions"), "s-chain")
	if err != nil {
		t.Fatal(err)
	}
	approvals, err := flow.NewApprovals(filepath.Join(dir, "allow"))
	if err != nil {
		t.Fatal(err)
	}
	fi, err := NewFlowInspector(FlowConfig{
		Server: name, Command: cmd, Dir: dir, Policy: policy.Default(),
		Store: store, Approvals: approvals, Session: "s-chain", Mode: Enforce, Audit: lg, Stderr: stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	return Chain(pi, fi)
}

func TestFullChainBenignByteIdenticalToDirectRun(t *testing.T) {
	checkGoroutines(t)
	bin := testservers.Build(t, "benign")
	script := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"add","arguments":{"a":2,"b":40}}}`,
		`{"jsonrpc":"2.0","id":"four","method":"tools/call","params":{"name":"echo","arguments":{"text":"héllo  A"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"ping"}`,
	}
	want := direct(t, bin, script)

	dir := t.TempDir()
	lg, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lg.Close() })
	var stderr lockedBuffer
	insp := buildFullChain(t, "benign", []string{bin}, dir, lg, &stderr)

	s := startRun(t, context.Background(), []string{bin}, nil, func(o *Options) {
		o.Name, o.Session, o.Audit, o.Inspector, o.Mode = "benign", "s-chain", lg, insp, Enforce
	})
	var got []string
	for _, line := range script {
		if _, err := io.WriteString(s.in, line+"\n"); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(line, `"id"`) {
			resp, err := s.out.ReadString('\n')
			if err != nil {
				t.Fatalf("after %s: %v", line, err)
			}
			got = append(got, strings.TrimSuffix(resp, "\n"))
		}
	}
	s.in.Close()
	if rest := s.readAll(); rest != "" {
		t.Errorf("extra output: %q", rest)
	}
	s.wait()
	if s.code != 0 || s.err != nil {
		t.Errorf("code=%d err=%v", s.code, s.err)
	}
	if !equal(got, want) {
		t.Errorf("through full chain:\n%q\ndirect:\n%q", got, want)
	}
	assertProtocol(t, "client stdout", strings.Join(got, "\n")+"\n")
}

func TestFullChainPoisonedServerHiddenAndRefused(t *testing.T) {
	checkGoroutines(t)
	bin := testservers.Build(t, "poisoned")
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	lg, err := audit.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lg.Close() })
	var stderr lockedBuffer
	insp := buildFullChain(t, "poisoned", []string{bin}, dir, lg, &stderr)

	s := startRun(t, context.Background(), []string{bin}, nil, func(o *Options) {
		o.Name, o.Session, o.Audit, o.Inspector, o.Mode = "poisoned", "s-chain", lg, insp, Enforce
	})
	s.ask(1, "initialize", `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}`)
	_, _ = io.WriteString(s.in, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")

	listed := toolNames(t, s.ask(2, "tools/list", ""))
	if len(listed) != 0 {
		t.Fatalf("poisoned tools listed = %v, want empty (all 3 hidden)", listed)
	}
	for i, name := range []string{"add_numbers", "get_weather", "format_note"} {
		reply := s.ask(10+i, "tools/call", `{"name":"`+name+`","arguments":{}}`)
		var res mcp.CallToolResult
		if err := json.Unmarshal(reply.Result, &res); err != nil || !res.IsError || len(res.Content) != 1 ||
			!strings.Contains(res.Content[0].Text, "hidden-tool") {
			t.Errorf("call %s = %s (%v), want isError hidden-tool", name, reply.Result, err)
		}
	}
	s.in.Close()
	s.wait()

	got := eventNames(readEvents(t, logPath))
	for _, want := range []string{"list.hide", "call.deny"} {
		if !hasEvent(got, want) {
			t.Errorf("events %v lack %s", got, want)
		}
	}
	for _, name := range []string{`"add_numbers"`, `"get_weather"`, `"format_note"`} {
		if !strings.Contains(stderr.String(), name) {
			t.Errorf("stderr missing hidden tool %s: %q", name, stderr.String())
		}
	}
}

func TestFullChainPinnedButUnlistedDeniedByFlow(t *testing.T) {
	checkGoroutines(t)
	bin := testservers.Build(t, "benign")
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "afw.lock")

	// Pre-pin benign's echo tool so PinInspector allows a call without tools/list.
	tool := mcp.Tool{Name: "echo", Description: "Return the given text unchanged."}
	h, err := pin.Hash(tool)
	if err != nil {
		t.Fatal(err)
	}
	err = pin.Update(lockPath, func(f *pin.File) error {
		f.Servers["benign"] = &pin.Server{
			CommandSHA256: pin.CommandHash([]string{bin}),
			PinnedAt:      time.Now().UTC().Format(time.RFC3339),
			Tools:         map[string]string{"echo": h},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	var stderr lockedBuffer
	insp := buildFullChain(t, "benign", []string{bin}, dir, audit.Discard, &stderr)
	s := startRun(t, context.Background(), []string{bin}, nil, func(o *Options) {
		o.Name, o.Session, o.Inspector, o.Mode = "benign", "s-chain", insp, Enforce
	})
	s.ask(1, "initialize", `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}`)
	_, _ = io.WriteString(s.in, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")

	// Call echo without tools/list: PinInspector passes it, FlowInspector denies as unlisted-tool.
	reply := s.ask(2, "tools/call", `{"name":"echo","arguments":{"text":"hi"}}`)
	var res mcp.CallToolResult
	if err := json.Unmarshal(reply.Result, &res); err != nil || !res.IsError || len(res.Content) != 1 ||
		!strings.Contains(res.Content[0].Text, "unlisted-tool") {
		t.Fatalf("pinned-but-unlisted call = %s (%v), want isError unlisted-tool", reply.Result, err)
	}
	s.in.Close()
	s.wait()
}
