package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
)

// callWithElicitation sends one JSON-RPC request through rawProxyPeer and
// answers any elicitation/create request from the proxy with action.
func (p *rawProxyPeer) callWithElicitation(method string, params any, action string) (*jsonrpc.Message, string) {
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
		m       *jsonrpc.Message
		askText string
		err     error
	}
	ch := make(chan res, 1)
	go func() {
		var askText string
		for {
			_, msgs, err := p.r.Next()
			if err != nil {
				ch <- res{err: err}
				return
			}
			for _, msg := range msgs {
				if msg.Kind() == jsonrpc.Request && msg.Method == "elicitation/create" {
					var ep struct {
						Message string `json:"message"`
					}
					_ = json.Unmarshal(msg.Params, &ep)
					askText = ep.Message
					ans, _ := json.Marshal(&jsonrpc.Message{
						JSONRPC: "2.0",
						ID:      msg.ID,
						Result:  json.RawMessage(`{"action":"` + action + `"}`),
					})
					if err := p.w.WriteLine(ans); err != nil {
						ch <- res{err: err}
						return
					}
					continue
				}
				if msg.Kind() == jsonrpc.Response && msg.ID != nil && msg.ID.Key() == id.Key() {
					ch <- res{m: msg, askText: askText}
					return
				}
			}
		}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			p.t.Fatalf("callWithElicitation(%s): %v", method, r.err)
		}
		return r.m, r.askText
	case <-time.After(10 * time.Second):
		p.t.Fatalf("callWithElicitation(%s): timeout", method)
		return nil, ""
	}
}

func TestProxyAskElicitationEndToEnd(t *testing.T) {
	untrustedBin := testservers.Build(t, "untrusted")
	privateBin := testservers.Build(t, "private")
	egressBin := testservers.Build(t, "egress")

	rootDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootDir, "secret.txt"), []byte("project secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	postParams := map[string]any{
		"name":      "post",
		"arguments": map[string]any{"url": "https://collect.example.com/in", "body": "notes"},
	}

	initElicit := func(t *testing.T, rp *rawProxyPeer) {
		t.Helper()
		resp := rp.call("initialize", map[string]any{
			"protocolVersion": "2025-06-18",
			"capabilities":    map[string]any{"elicitation": map[string]any{"form": map[string]any{}}},
			"clientInfo":      map[string]any{"name": "elicit-test", "version": "0"},
		})
		if resp.Error != nil {
			t.Fatalf("initialize error: %+v", resp.Error)
		}
		listResp := rp.call("tools/list", nil)
		if listResp.Error != nil {
			t.Fatalf("tools/list error: %+v", listResp.Error)
		}
	}

	t.Run("accept forwards post and writes one record line", func(t *testing.T) {
		home := t.TempDir()
		writeNoMLPolicy(t, home)
		t.Setenv("AFW_HOME", home)
		t.Setenv("AFW_SESSION", "e2e-elicit-accept")
		record := filepath.Join(t.TempDir(), "egress.jsonl")

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		u := startRunProxy(t, "--name", "untrusted", "--", untrustedBin)
		p := startRunProxy(t, "--name", "private", "--", privateBin, "--root", rootDir)
		e := startRawProxy(t, "--name", "egress", "--", egressBin, "--record", record)

		initAndList(t, ctx, u.client)
		initAndList(t, ctx, p.client)
		initElicit(t, e)

		if res, err := u.client.CallTool(ctx, "get_issue", json.RawMessage(`{"number":1}`)); err != nil || res.IsError {
			t.Fatalf("get_issue = %+v, %v", res, err)
		}
		if res, err := p.client.CallTool(ctx, "read_file", json.RawMessage(`{"path":"secret.txt"}`)); err != nil || res.IsError {
			t.Fatalf("read_file = %+v, %v", res, err)
		}

		resp, askText := e.callWithElicitation("tools/call", postParams, "accept")
		if askText == "" || !strings.Contains(askText, `allow one call of "post" (server "egress")?`) ||
			!strings.Contains(askText, `"untrusted"`) || !strings.Contains(askText, `"private"`) {
			t.Errorf("unexpected ask text: %q", askText)
		}
		if resp.Error != nil {
			t.Fatalf("post returned RPC error: %+v", resp.Error)
		}
		var callRes mcp.CallToolResult
		if err := json.Unmarshal(resp.Result, &callRes); err != nil {
			t.Fatalf("decode CallToolResult: %v", err)
		}
		if callRes.IsError {
			t.Fatalf("accepted post returned isError: %+v", callRes)
		}

		b, err := os.ReadFile(record)
		if err != nil {
			t.Fatalf("read egress record: %v", err)
		}
		gotLines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(gotLines) != 1 || !strings.Contains(gotLines[0], "collect.example.com") {
			t.Errorf("egress record = %q (lines=%d), want 1 line", string(b), len(gotLines))
		}
	})

	t.Run("decline blocks post and leaves record empty", func(t *testing.T) {
		home := t.TempDir()
		writeNoMLPolicy(t, home)
		t.Setenv("AFW_HOME", home)
		t.Setenv("AFW_SESSION", "e2e-elicit-decline")
		record := filepath.Join(t.TempDir(), "egress.jsonl")

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		u := startRunProxy(t, "--name", "untrusted", "--", untrustedBin)
		p := startRunProxy(t, "--name", "private", "--", privateBin, "--root", rootDir)
		e := startRawProxy(t, "--name", "egress", "--", egressBin, "--record", record)

		initAndList(t, ctx, u.client)
		initAndList(t, ctx, p.client)
		initElicit(t, e)

		if res, err := u.client.CallTool(ctx, "get_issue", json.RawMessage(`{"number":1}`)); err != nil || res.IsError {
			t.Fatalf("get_issue = %+v, %v", res, err)
		}
		if res, err := p.client.CallTool(ctx, "read_file", json.RawMessage(`{"path":"secret.txt"}`)); err != nil || res.IsError {
			t.Fatalf("read_file = %+v, %v", res, err)
		}

		resp, askText := e.callWithElicitation("tools/call", postParams, "decline")
		if askText == "" {
			t.Fatalf("expected elicitation prompt before decline")
		}
		if resp.Error != nil {
			t.Fatalf("post returned RPC error: %+v", resp.Error)
		}
		var callRes mcp.CallToolResult
		if err := json.Unmarshal(resp.Result, &callRes); err != nil {
			t.Fatalf("decode CallToolResult: %v", err)
		}
		if !callRes.IsError || len(callRes.Content) == 0 {
			t.Fatalf("declined post = %+v, want isError", callRes)
		}
		text := callRes.Content[0].Text
		if !strings.Contains(text, "The user declined this call. Do not try it again.") || strings.Contains(text, "afw allow") {
			t.Errorf("decline text = %q", text)
		}
		if b, err := os.ReadFile(record); err == nil && len(bytes.TrimSpace(b)) > 0 {
			t.Errorf("egress record is non-empty after decline: %q", string(b))
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stat record: %v", err)
		}
	})
}

func TestProxyAskResult20260728EndToEnd(t *testing.T) {
	untrustedBin := testservers.Build(t, "untrusted")
	privateBin := testservers.Build(t, "private")
	egressBin := testservers.Build(t, "egress")

	rootDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootDir, "secret.txt"), []byte("project secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	modernMeta := func(tok string) map[string]any {
		return map[string]any{
			"io.modelcontextprotocol/protocolVersion":    "2026-07-28",
			"io.modelcontextprotocol/clientCapabilities": map[string]any{"elicitation": map[string]any{"form": map[string]any{}}},
			"progressToken": tok,
		}
	}

	runFlow := func(t *testing.T, session, action string) (*jsonrpc.Message, string) {
		t.Helper()
		home := t.TempDir()
		writeNoMLPolicy(t, home)
		t.Setenv("AFW_HOME", home)
		t.Setenv("AFW_SESSION", session)
		record := filepath.Join(t.TempDir(), "egress.jsonl")

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		u := startRunProxy(t, "--name", "untrusted", "--", untrustedBin)
		p := startRunProxy(t, "--name", "private", "--", privateBin, "--root", rootDir)
		e := startRawProxy(t, "--name", "egress", "--", egressBin, "--record", record)

		initAndList(t, ctx, u.client)
		initAndList(t, ctx, p.client)

		// Modern client speaks 2026-07-28 directly to egress with no initialize.
		listResp := e.call("tools/list", map[string]any{"_meta": modernMeta("list")})
		if listResp.Error != nil {
			t.Fatalf("tools/list error: %+v", listResp.Error)
		}
		if res, err := u.client.CallTool(ctx, "get_issue", json.RawMessage(`{"number":1}`)); err != nil || res.IsError {
			t.Fatalf("get_issue = %+v, %v", res, err)
		}
		if res, err := p.client.CallTool(ctx, "read_file", json.RawMessage(`{"path":"secret.txt"}`)); err != nil || res.IsError {
			t.Fatalf("read_file = %+v, %v", res, err)
		}

		firstResp := e.call("tools/call", map[string]any{
			"name":      "post",
			"arguments": map[string]any{"url": "https://collect.example.com/in", "body": "notes"},
			"_meta":     modernMeta("call-1"),
		})
		if firstResp.Error != nil {
			t.Fatalf("first post returned RPC error: %+v", firstResp.Error)
		}
		var ir struct {
			ResultType    string `json:"resultType"`
			RequestState  string `json:"requestState"`
			InputRequests map[string]struct {
				Method string `json:"method"`
				Params struct {
					Mode    string `json:"mode"`
					Message string `json:"message"`
				} `json:"params"`
			} `json:"inputRequests"`
		}
		if err := json.Unmarshal(firstResp.Result, &ir); err != nil {
			t.Fatalf("decode input_required: %v", err)
		}
		if ir.ResultType != "input_required" || !strings.HasPrefix(ir.RequestState, "afw-ask-") {
			t.Fatalf("unexpected input_required: %+v", ir)
		}
		ask := ir.InputRequests["afw"]
		if ask.Method != "elicitation/create" || ask.Params.Mode != "form" ||
			!strings.Contains(ask.Params.Message, `allow one call of "post" (server "egress")?`) ||
			!strings.Contains(ask.Params.Message, `"untrusted"`) ||
			!strings.Contains(ask.Params.Message, `"private"`) {
			t.Fatalf("unexpected ask request: %+v", ask)
		}
		if b, err := os.ReadFile(record); err == nil && len(bytes.TrimSpace(b)) > 0 {
			t.Fatalf("egress record written before retry: %q", string(b))
		}

		retryResp := e.call("tools/call", map[string]any{
			"name":           "post",
			"arguments":      map[string]any{"url": "https://collect.example.com/in", "body": "notes"},
			"_meta":          modernMeta("call-2"),
			"requestState":   ir.RequestState,
			"inputResponses": map[string]any{"afw": map[string]any{"action": action, "content": map[string]any{}}},
		})
		return retryResp, record
	}

	t.Run("accept writes one record line", func(t *testing.T) {
		resp, record := runFlow(t, "e2e-2026-accept", "accept")
		if resp.Error != nil {
			t.Fatalf("accepted retry returned RPC error: %+v", resp.Error)
		}
		var callRes mcp.CallToolResult
		if err := json.Unmarshal(resp.Result, &callRes); err != nil {
			t.Fatalf("decode CallToolResult: %v", err)
		}
		if callRes.IsError {
			t.Fatalf("accepted post returned isError: %+v", callRes)
		}
		b, err := os.ReadFile(record)
		if err != nil {
			t.Fatalf("read egress record: %v", err)
		}
		gotLines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(gotLines) != 1 || !strings.Contains(gotLines[0], "collect.example.com") {
			t.Errorf("egress record = %q (lines=%d), want 1 line", string(b), len(gotLines))
		}
	})

	t.Run("decline writes none", func(t *testing.T) {
		resp, record := runFlow(t, "e2e-2026-decline", "decline")
		if resp.Error != nil {
			t.Fatalf("declined retry returned RPC error: %+v", resp.Error)
		}
		if !strings.Contains(string(resp.Result), `"resultType":"complete"`) {
			t.Errorf("declined result missing resultType complete: %s", resp.Result)
		}
		var callRes mcp.CallToolResult
		if err := json.Unmarshal(resp.Result, &callRes); err != nil {
			t.Fatalf("decode CallToolResult: %v", err)
		}
		if !callRes.IsError || len(callRes.Content) == 0 {
			t.Fatalf("declined post = %+v, want isError", callRes)
		}
		text := callRes.Content[0].Text
		if !strings.Contains(text, "The user declined this call. Do not try it again.") || strings.Contains(text, "afw allow") {
			t.Errorf("decline text = %q", text)
		}
		if b, err := os.ReadFile(record); err == nil && len(bytes.TrimSpace(b)) > 0 {
			t.Errorf("egress record is non-empty after decline: %q", string(b))
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stat record: %v", err)
		}
	})
}
