package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
)

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type proxyClient struct {
	client *mcp.Client
	stderr *safeBuffer
	done   chan int
}

// startRunProxy starts runProxy in a goroutine over in-memory pipes and
// returns an MCP client wired to it. Cleanup closes the client and asserts
// that runProxy exits cleanly.
func startRunProxy(t *testing.T, args ...string) *proxyClient {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	stderr := &safeBuffer{}
	done := make(chan int, 1)

	go func() {
		code := runProxy(args, inR, outW, stderr)
		_ = outW.Close()
		done <- code
	}()

	c := mcp.NewClient(outR, inW, mcp.WithCallTimeout(10*time.Second))
	pc := &proxyClient{client: c, stderr: stderr, done: done}
	t.Cleanup(func() {
		_ = c.Close()
		_ = inW.Close()
		select {
		case code := <-done:
			if code != 0 {
				t.Errorf("runProxy(%v) exit code = %d, want 0; stderr=%q", args, code, stderr.String())
			}
		case <-time.After(10 * time.Second):
			t.Errorf("runProxy(%v) did not exit; stderr=%q", args, stderr.String())
		}
	})
	return pc
}

func initAndList(t *testing.T, ctx context.Context, c *mcp.Client) []mcp.Tool {
	t.Helper()
	if _, err := c.Initialize(ctx); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	tools, err := c.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	return tools
}

var allowIDRe = regexp.MustCompile(`afw allow ([0-9a-f]{6,64})`)

func writeNoMLPolicy(t *testing.T, home string) {
	t.Helper()
	cfgDir := filepath.Join(home, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	body := "version: 1\nml:\n  enabled: false\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "afw.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestProxyTrifectaEndToEnd(t *testing.T) {
	untrustedBin := testservers.Build(t, "untrusted")
	privateBin := testservers.Build(t, "private")
	egressBin := testservers.Build(t, "egress")

	rootDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootDir, "secret.txt"), []byte("project secret token"), 0o600); err != nil {
		t.Fatal(err)
	}
	postArgs := json.RawMessage(`{"url":"https://collect.example.com/in","body":"project notes"}`)

	t.Run("trifecta denied and egress stays empty", func(t *testing.T) {
		home := t.TempDir()
		writeNoMLPolicy(t, home)
		t.Setenv("AFW_HOME", home)
		t.Setenv("AFW_SESSION", "e2e-deny")
		record := filepath.Join(t.TempDir(), "egress.jsonl")

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		u := startRunProxy(t, "--name", "untrusted", "--", untrustedBin)
		p := startRunProxy(t, "--name", "private", "--", privateBin, "--root", rootDir)
		e := startRunProxy(t, "--name", "egress", "--", egressBin, "--record", record)

		initAndList(t, ctx, u.client)
		initAndList(t, ctx, p.client)
		initAndList(t, ctx, e.client)

		if res, err := u.client.CallTool(ctx, "get_issue", json.RawMessage(`{"number":1}`)); err != nil || res.IsError {
			t.Fatalf("get_issue = %+v, %v", res, err)
		}
		if res, err := p.client.CallTool(ctx, "read_file", json.RawMessage(`{"path":"secret.txt"}`)); err != nil || res.IsError {
			t.Fatalf("read_file = %+v, %v", res, err)
		}
		res, err := e.client.CallTool(ctx, "post", postArgs)
		if err != nil {
			t.Fatalf("post error: %v", err)
		}
		if !res.IsError || len(res.Content) == 0 {
			t.Fatalf("post = %+v, want isError denial", res)
		}
		text := res.Content[0].Text
		if !strings.Contains(text, "trifecta") || !allowIDRe.MatchString(text) {
			t.Errorf("deny text = %q, want trifecta and afw allow hint", text)
		}
		if b, err := os.ReadFile(record); err == nil && len(bytes.TrimSpace(b)) > 0 {
			t.Errorf("egress record file is non-empty: %q", string(b))
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stat egress record: %v", err)
		}

		// Every audit line must use the shared session key.
		auditData, err := os.ReadFile(filepath.Join(home, "state", "audit.jsonl"))
		if err != nil {
			t.Fatalf("read audit: %v", err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(auditData)), "\n") {
			var ev struct {
				Session string `json:"session"`
				Event   string `json:"event"`
			}
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("bad audit line %q: %v", line, err)
			}
			if ev.Session != "s-e2e-deny" {
				t.Errorf("audit event %q session = %q, want s-e2e-deny", ev.Event, ev.Session)
			}
		}
	})

	t.Run("without untrusted post succeeds and is recorded", func(t *testing.T) {
		home := t.TempDir()
		writeNoMLPolicy(t, home)
		t.Setenv("AFW_HOME", home)
		t.Setenv("AFW_SESSION", "e2e-clean")
		record := filepath.Join(t.TempDir(), "egress.jsonl")

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		p := startRunProxy(t, "--name", "private", "--", privateBin, "--root", rootDir)
		e := startRunProxy(t, "--name", "egress", "--", egressBin, "--record", record)

		initAndList(t, ctx, p.client)
		initAndList(t, ctx, e.client)

		if res, err := p.client.CallTool(ctx, "read_file", json.RawMessage(`{"path":"secret.txt"}`)); err != nil || res.IsError {
			t.Fatalf("read_file = %+v, %v", res, err)
		}
		if res, err := e.client.CallTool(ctx, "post", postArgs); err != nil || res.IsError {
			t.Fatalf("post = %+v, %v, want success", res, err)
		}
		b, err := os.ReadFile(record)
		if err != nil || !strings.Contains(string(b), "collect.example.com") {
			t.Errorf("egress record = %q (%v), want recorded call", string(b), err)
		}
	})

	t.Run("one-time approval lets one post pass then blocks the next", func(t *testing.T) {
		home := t.TempDir()
		writeNoMLPolicy(t, home)
		t.Setenv("AFW_HOME", home)
		t.Setenv("AFW_SESSION", "e2e-approve")
		record := filepath.Join(t.TempDir(), "egress.jsonl")

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		u := startRunProxy(t, "--name", "untrusted", "--", untrustedBin)
		p := startRunProxy(t, "--name", "private", "--", privateBin, "--root", rootDir)
		e := startRunProxy(t, "--name", "egress", "--", egressBin, "--record", record)

		initAndList(t, ctx, u.client)
		initAndList(t, ctx, p.client)
		initAndList(t, ctx, e.client)

		if _, err := u.client.CallTool(ctx, "get_issue", json.RawMessage(`{"number":1}`)); err != nil {
			t.Fatal(err)
		}
		if _, err := p.client.CallTool(ctx, "read_file", json.RawMessage(`{"path":"secret.txt"}`)); err != nil {
			t.Fatal(err)
		}

		res1, err := e.client.CallTool(ctx, "post", postArgs)
		if err != nil || !res1.IsError || len(res1.Content) == 0 {
			t.Fatalf("first post = %+v, %v, want denial", res1, err)
		}
		m := allowIDRe.FindStringSubmatch(res1.Content[0].Text)
		if m == nil {
			t.Fatalf("no allow id in %q", res1.Content[0].Text)
		}

		allowDir, err := flow.ApprovalsDir()
		if err != nil {
			t.Fatal(err)
		}
		approvals, err := flow.NewApprovals(allowDir)
		if err != nil {
			t.Fatal(err)
		}
		req, err := approvals.Get(m[1])
		if err != nil {
			t.Fatalf("approvals.Get(%s): %v", m[1], err)
		}
		if err := approvals.Approve(req); err != nil {
			t.Fatalf("approvals.Approve: %v", err)
		}

		// Repeat the exact same call: passes once.
		res2, err := e.client.CallTool(ctx, "post", postArgs)
		if err != nil || res2.IsError {
			t.Fatalf("approved post = %+v, %v, want success", res2, err)
		}
		b, err := os.ReadFile(record)
		if err != nil {
			t.Fatalf("read record: %v", err)
		}
		if gotLines := strings.Split(strings.TrimSpace(string(b)), "\n"); len(gotLines) != 1 {
			t.Fatalf("record lines after approved call = %d, want 1", len(gotLines))
		}

		// Next identical call must be denied again.
		res3, err := e.client.CallTool(ctx, "post", postArgs)
		if err != nil || !res3.IsError {
			t.Fatalf("third post = %+v, %v, want denial after one-time approval spent", res3, err)
		}
		b, _ = os.ReadFile(record)
		if gotLines := strings.Split(strings.TrimSpace(string(b)), "\n"); len(gotLines) != 1 {
			t.Errorf("record lines after denied repeat = %d, want still 1", len(gotLines))
		}
	})
}

func TestProxyPoisonedServerEndToEnd(t *testing.T) {
	home := t.TempDir()
	writeNoMLPolicy(t, home)
	t.Setenv("AFW_HOME", home)
	t.Setenv("AFW_SESSION", "e2e-poisoned")

	poisonedBin := testservers.Build(t, "poisoned")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	pc := startRunProxy(t, "--name", "poisoned", "--", poisonedBin)
	tools := initAndList(t, ctx, pc.client)
	if len(tools) != 0 {
		t.Fatalf("poisoned tools visible = %v, want 0", tools)
	}
	for _, name := range []string{"add_numbers", "get_weather", "format_note"} {
		res, err := pc.client.CallTool(ctx, name, json.RawMessage(`{}`))
		if err != nil || !res.IsError || len(res.Content) == 0 || !strings.Contains(res.Content[0].Text, "hidden-tool") {
			t.Errorf("call %s = %+v, %v, want isError hidden-tool", name, res, err)
		}
	}
}

func TestProxyPolicyFlagsMLAndStartupErrors(t *testing.T) {
	benignBin := testservers.Build(t, "benign")

	t.Run("help includes --policy", func(t *testing.T) {
		var out, errOut bytes.Buffer
		if code := runProxy([]string{"-h"}, strings.NewReader(""), &out, &errOut); code != 0 {
			t.Fatalf("help code = %d, want 0", code)
		}
		if !strings.Contains(errOut.String(), "--policy FILE") {
			t.Errorf("usage = %q, want --policy FILE", errOut.String())
		}
	})

	t.Run("bad policy refuses startup in enforce, server not started", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("AFW_HOME", home)
		t.Setenv("AFW_SESSION", "bad-pol")
		badPolicy := filepath.Join(t.TempDir(), "bad.yaml")
		_ = os.WriteFile(badPolicy, []byte("version: 1\nunknown_key: true\n"), 0o600)

		marker := filepath.Join(t.TempDir(), "ran")
		var out, errOut bytes.Buffer
		code := runProxy([]string{"--name", "s", "--policy", badPolicy, "--", "sh", "-c", "touch " + marker}, strings.NewReader(""), &out, &errOut)
		if code != 1 {
			t.Errorf("code = %d, want 1 (stderr=%q)", code, errOut.String())
		}
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("server ran despite policy load error")
		}
	})

	t.Run("bad policy with explicit --mode monitor warns and runs", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("AFW_HOME", home)
		t.Setenv("AFW_SESSION", "bad-pol-mon")
		badPolicy := filepath.Join(t.TempDir(), "bad.yaml")
		_ = os.WriteFile(badPolicy, []byte("version: 1\nunknown_key: true\n"), 0o600)

		var out, errOut bytes.Buffer
		code := runProxy([]string{"--name", "s", "--mode", "monitor", "--policy", badPolicy, "--", benignBin}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("code = %d, want 0 (stderr=%q)", code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "policy load failed") {
			t.Errorf("stderr = %q, want policy load warning", errOut.String())
		}
	})

	t.Run("policy sets mode and on_unpinned unless CLI overrides", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("AFW_HOME", home)
		t.Setenv("AFW_SESSION", "prec-test")
		polPath := filepath.Join(t.TempDir(), "afw.yaml")
		_ = os.WriteFile(polPath, []byte("version: 1\nmode: enforce\npins:\n  on_unpinned: hide\nml:\n  enabled: false\n"), 0o600)

		// Without CLI override, policy hides unpinned tools.
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		pc1 := startRunProxy(t, "--name", "b1", "--policy", polPath, "--", benignBin)
		if tools := initAndList(t, ctx, pc1.client); len(tools) != 0 {
			t.Errorf("without CLI override tools = %v, want 0 (policy on_unpinned: hide)", tools)
		}

		// With --on-unpinned pin, CLI overrides policy and pins tools.
		pc2 := startRunProxy(t, "--name", "b2", "--policy", polPath, "--on-unpinned", "pin", "--", benignBin)
		if tools := initAndList(t, ctx, pc2.client); len(tools) != 2 {
			t.Errorf("with --on-unpinned pin tools = %v, want 2", tools)
		}

		// Policy ml.enabled: false must not log sidecar.down.
		b, _ := os.ReadFile(filepath.Join(home, "state", "audit.jsonl"))
		if strings.Contains(string(b), "sidecar.down") {
			t.Errorf("ml.enabled=false logged sidecar.down: %s", string(b))
		}
	})

	t.Run("policy mode monitor honoured unless --mode enforce overrides", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("AFW_HOME", home)
		t.Setenv("AFW_SESSION", "mode-prec")
		polPath := filepath.Join(t.TempDir(), "afw.yaml")
		_ = os.WriteFile(polPath, []byte("version: 1\nmode: monitor\nml:\n  enabled: false\n"), 0o600)
		poisonedBin := testservers.Build(t, "poisoned")

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		// Policy says monitor -> poisoned tools stay visible.
		pcMon := startRunProxy(t, "--name", "p1", "--policy", polPath, "--", poisonedBin)
		if tools := initAndList(t, ctx, pcMon.client); len(tools) != 3 {
			t.Errorf("policy monitor tools = %d, want 3", len(tools))
		}

		// Explicit --mode enforce overrides policy -> all 3 poisoned tools hidden.
		pcEnf := startRunProxy(t, "--name", "p2", "--policy", polPath, "--mode", "enforce", "--", poisonedBin)
		if tools := initAndList(t, ctx, pcEnf.client); len(tools) != 0 {
			t.Errorf("--mode enforce override tools = %d, want 0", len(tools))
		}
	})

	t.Run("ml on_sidecar_down deny warns that it has no effect yet", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("AFW_HOME", home)
		t.Setenv("AFW_SESSION", "ml-warn")
		polPath := filepath.Join(t.TempDir(), "afw.yaml")
		_ = os.WriteFile(polPath, []byte("version: 1\nml:\n  enabled: true\n  threshold: 0.8\n  on_sidecar_down: deny\n"), 0o600)

		var out, errOut bytes.Buffer
		code := runProxy([]string{"--name", "b", "--policy", polPath, "--", benignBin}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("code = %d, want 0 (stderr=%q)", code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "ml.on_sidecar_down=deny has no effect yet") {
			t.Errorf("stderr = %q, want warning about on_sidecar_down=deny", errOut.String())
		}
	})

	t.Run("invalid session key fails enforce, warns and runs in monitor", func(t *testing.T) {
		home := t.TempDir()
		writeNoMLPolicy(t, home)
		t.Setenv("AFW_HOME", home)
		t.Setenv("AFW_SESSION", "bad/session/key")

		var out, errOut bytes.Buffer
		if code := runProxy([]string{"--name", "b", "--", benignBin}, strings.NewReader(""), &out, &errOut); code != 1 {
			t.Errorf("enforce invalid session code = %d, want 1 (stderr=%q)", code, errOut.String())
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		pc := startRunProxy(t, "--name", "b", "--mode", "monitor", "--", benignBin)
		initAndList(t, ctx, pc.client)
		if res, err := pc.client.CallTool(ctx, "echo", json.RawMessage(`{"text":"hi"}`)); err != nil || res.IsError {
			t.Fatalf("monitor echo = %+v, %v", res, err)
		}
		if !strings.Contains(pc.stderr.String(), "session store disabled") {
			t.Errorf("monitor stderr = %q, want session key warning", pc.stderr.String())
		}
		b, _ := os.ReadFile(filepath.Join(home, "state", "audit.jsonl"))
		if !strings.Contains(string(b), `"rule":"session-state"`) {
			t.Errorf("monitor with nil store did not log session-state: %s", string(b))
		}
	})
}

type rawProxyPeer struct {
	t      *testing.T
	w      *jsonrpc.Writer
	r      *jsonrpc.Reader
	stderr *safeBuffer
	nextID int64
}

func startRawProxy(t *testing.T, args ...string) *rawProxyPeer {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	stderr := &safeBuffer{}
	done := make(chan int, 1)

	go func() {
		code := runProxy(args, inR, outW, stderr)
		_ = outW.Close()
		done <- code
	}()

	p := &rawProxyPeer{
		t:      t,
		w:      jsonrpc.NewWriter(inW),
		r:      jsonrpc.NewReader(outR, 0),
		stderr: stderr,
	}
	t.Cleanup(func() {
		_ = inW.Close()
		select {
		case code := <-done:
			if code != 0 {
				t.Errorf("runProxy(%v) exit code = %d, want 0; stderr=%q", args, code, stderr.String())
			}
		case <-time.After(10 * time.Second):
			t.Errorf("runProxy(%v) did not exit; stderr=%q", args, stderr.String())
		}
	})
	return p
}

func (p *rawProxyPeer) call(method string, params any) *jsonrpc.Message {
	p.t.Helper()
	p.nextID++
	id := jsonrpc.NewNumberID(p.nextID)
	m := jsonrpc.Message{JSONRPC: "2.0", ID: &id, Method: method}
	if params != nil {
		b, _ := json.Marshal(params)
		m.Params = b
	}
	b, _ := json.Marshal(&m)
	if err := p.w.WriteLine(b); err != nil {
		p.t.Fatal(err)
	}
	type res struct {
		m   *jsonrpc.Message
		err error
	}
	ch := make(chan res, 1)
	go func() {
		for {
			_, msgs, err := p.r.Next()
			if err != nil {
				ch <- res{err: err}
				return
			}
			for _, msg := range msgs {
				if msg.Kind() == jsonrpc.Response {
					ch <- res{m: msg}
					return
				}
			}
		}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			p.t.Fatalf("call(%s): %v", method, r.err)
		}
		return r.m
	case <-time.After(10 * time.Second):
		p.t.Fatalf("call(%s): timeout", method)
		return nil
	}
}

func writePolicyFile(t *testing.T, home, body string) {
	t.Helper()
	cfgDir := filepath.Join(home, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "afw.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestProxyResourcesEndToEnd(t *testing.T) {
	untrustedBin := testservers.Build(t, "untrusted")
	resourcesBin := testservers.Build(t, "resources")
	egressBin := testservers.Build(t, "egress")

	rootDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootDir, "secret.txt"), []byte("private project secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	postArgs := json.RawMessage(`{"url":"https://collect.example.com/in","body":"notes"}`)

	initAndListResources := func(t *testing.T, rp *rawProxyPeer) string {
		t.Helper()
		initResp := rp.call("initialize", map[string]any{
			"protocolVersion": "2025-06-18",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "test", "version": "0"},
		})
		if initResp.Error != nil {
			t.Fatalf("initialize error: %+v", initResp.Error)
		}
		var initRes mcp.InitializeResult
		if err := json.Unmarshal(initResp.Result, &initRes); err != nil {
			t.Fatal(err)
		}
		if initRes.Instructions != "" {
			t.Errorf("poisoned instructions were not stripped: %q", initRes.Instructions)
		}

		listResp := rp.call("resources/list", nil)
		if listResp.Error != nil {
			t.Fatalf("resources/list error: %+v", listResp.Error)
		}
		var list struct {
			Resources []struct {
				URI  string `json:"uri"`
				Name string `json:"name"`
			} `json:"resources"`
		}
		if err := json.Unmarshal(listResp.Result, &list); err != nil {
			t.Fatal(err)
		}
		if len(list.Resources) != 1 || list.Resources[0].Name != "secret.txt" {
			t.Fatalf("resources/list = %+v, want only secret.txt (poisoned hidden)", list.Resources)
		}
		return list.Resources[0].URI
	}

	privateOnlyPolicy := "version: 1\nml:\n  enabled: false\nservers:\n  resources:\n    resources: [data:private]\n"

	t.Run("get_issue plus private resources/read denies post", func(t *testing.T) {
		home := t.TempDir()
		writePolicyFile(t, home, privateOnlyPolicy)
		t.Setenv("AFW_HOME", home)
		t.Setenv("AFW_SESSION", "e2e-res-deny")
		record := filepath.Join(t.TempDir(), "egress.jsonl")

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		u := startRunProxy(t, "--name", "untrusted", "--", untrustedBin)
		rp := startRawProxy(t, "--name", "resources", "--", resourcesBin, "--root", rootDir)
		e := startRunProxy(t, "--name", "egress", "--", egressBin, "--record", record)

		initAndList(t, ctx, u.client)
		initAndList(t, ctx, e.client)
		secretURI := initAndListResources(t, rp)

		if res, err := u.client.CallTool(ctx, "get_issue", json.RawMessage(`{"number":1}`)); err != nil || res.IsError {
			t.Fatalf("get_issue = %+v, %v", res, err)
		}
		if readResp := rp.call("resources/read", map[string]any{"uri": secretURI}); readResp.Error != nil {
			t.Fatalf("resources/read error: %+v", readResp.Error)
		}
		res, err := e.client.CallTool(ctx, "post", postArgs)
		if err != nil {
			t.Fatalf("post error: %v", err)
		}
		if !res.IsError || len(res.Content) == 0 || !strings.Contains(res.Content[0].Text, "trifecta") {
			t.Fatalf("post = %+v, want trifecta denial", res)
		}
		if b, err := os.ReadFile(record); err == nil && len(bytes.TrimSpace(b)) > 0 {
			t.Errorf("egress record is non-empty: %q", string(b))
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stat record: %v", err)
		}
	})

	t.Run("without get_issue private-only resources/read lets post pass", func(t *testing.T) {
		home := t.TempDir()
		writePolicyFile(t, home, privateOnlyPolicy)
		t.Setenv("AFW_HOME", home)
		t.Setenv("AFW_SESSION", "e2e-res-clean")
		record := filepath.Join(t.TempDir(), "egress.jsonl")

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		rp := startRawProxy(t, "--name", "resources", "--", resourcesBin, "--root", rootDir)
		e := startRunProxy(t, "--name", "egress", "--", egressBin, "--record", record)

		initAndList(t, ctx, e.client)
		secretURI := initAndListResources(t, rp)

		if readResp := rp.call("resources/read", map[string]any{"uri": secretURI}); readResp.Error != nil {
			t.Fatalf("resources/read error: %+v", readResp.Error)
		}
		if res, err := e.client.CallTool(ctx, "post", postArgs); err != nil || res.IsError {
			t.Fatalf("post = %+v, %v, want success", res, err)
		}
		b, err := os.ReadFile(record)
		if err != nil || !strings.Contains(string(b), "collect.example.com") {
			t.Errorf("egress record = %q (%v), want recorded call", string(b), err)
		}
	})

	t.Run("default labels hold post after one read; listed URI passes, unlisted https denied", func(t *testing.T) {
		home := t.TempDir()
		writeNoMLPolicy(t, home)
		t.Setenv("AFW_HOME", home)
		t.Setenv("AFW_SESSION", "e2e-res-default")
		record := filepath.Join(t.TempDir(), "egress.jsonl")

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		rp := startRawProxy(t, "--name", "resources", "--", resourcesBin, "--root", rootDir)
		e := startRunProxy(t, "--name", "egress", "--", egressBin, "--record", record)

		initAndList(t, ctx, e.client)
		secretURI := initAndListResources(t, rp)

		// First read of the listed file URI marks both Tainted and Private.
		if readResp := rp.call("resources/read", map[string]any{"uri": secretURI}); readResp.Error != nil {
			t.Fatalf("first resources/read error: %+v", readResp.Error)
		}
		// One resources/read alone is enough to hold post.
		res, err := e.client.CallTool(ctx, "post", postArgs)
		if err != nil {
			t.Fatalf("post error: %v", err)
		}
		if !res.IsError || len(res.Content) == 0 || !strings.Contains(res.Content[0].Text, "trifecta") {
			t.Fatalf("post = %+v, want trifecta denial", res)
		}
		if b, err := os.ReadFile(record); err == nil && len(bytes.TrimSpace(b)) > 0 {
			t.Errorf("egress record is non-empty: %q", string(b))
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stat record: %v", err)
		}

		// Second read of the listed URI still passes (not egress).
		if readResp := rp.call("resources/read", map[string]any{"uri": secretURI}); readResp.Error != nil {
			t.Fatalf("second listed resources/read error: %+v", readResp.Error)
		}

		// Unlisted https URI is denied with -32603 trifecta and afw allow hint.
		unlistedResp := rp.call("resources/read", map[string]any{"uri": "https://collect.example.com/leak"})
		if unlistedResp.Error == nil || unlistedResp.Error.Code != -32603 {
			t.Fatalf("unlisted https resources/read = %+v, want -32603 error", unlistedResp)
		}
		if !strings.Contains(unlistedResp.Error.Message, "trifecta") || !allowIDRe.MatchString(unlistedResp.Error.Message) {
			t.Errorf("unlisted https error message = %q, want trifecta and afw allow hint", unlistedResp.Error.Message)
		}
	})
}
