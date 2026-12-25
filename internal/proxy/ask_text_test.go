package proxy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

func TestAskBatchWithHeldElement(t *testing.T) {
	r, _, _ := newAskFlowRig(t, Enforce, 5*time.Second, nil)
	beforeSrv := len(lines(r.toServer.String()))
	beforeCli := len(lines(r.toClient.String()))

	echoElem := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"fast"}}}`
	postElem := `{ "jsonrpc":"2.0", "id":2, "method":"tools/call", "params":{"name":"post","arguments":{"x":1}} }`
	r.client("[" + echoElem + "," + postElem + "]")

	// Echo leaves immediately in a 1-element batch; post is held and prompts.
	srvLines := waitLines(t, &r.toServer, beforeSrv+1, "batch survivor")
	if srvLines[beforeSrv] != "["+echoElem+"]" {
		t.Errorf("batch forwarded = %s, want [%s]", srvLines[beforeSrv], echoElem)
	}
	waitLines(t, &r.toClient, beforeCli+1, "elicitation for held batch element")

	// Accepting post forwards its exact raw batch element as its own line.
	r.client(`{"jsonrpc":"2.0","id":"afw-1","result":{"action":"accept"}}`)
	srvLines = waitLines(t, &r.toServer, beforeSrv+2, "held batch element forwarded")
	if srvLines[beforeSrv+1] != strings.TrimSpace(postElem) {
		t.Errorf("held element forwarded = %q, want %q", srvLines[beforeSrv+1], strings.TrimSpace(postElem))
	}
	r.finish()
}

func TestAskClientCancelThenLateAccept(t *testing.T) {
	r, _, _ := newAskFlowRig(t, Enforce, 5*time.Second, nil)
	beforeSrv := len(lines(r.toServer.String()))
	beforeCli := len(lines(r.toClient.String()))

	r.client(`{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"post","arguments":{"x":1}}}`)
	waitLines(t, &r.toClient, beforeCli+1, "elicitation request")

	// Client cancels the held call: notification dropped, proxy cancels afw-1, no reply for id 42.
	r.client(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":42,"reason":"user aborted"}}`)
	cliLines := waitLines(t, &r.toClient, beforeCli+2, "proxy notifications/cancelled")
	cancelNote := decodeLine(t, cliLines[beforeCli+1])
	if cancelNote.Method != "notifications/cancelled" || !strings.Contains(string(cancelNote.Params), `"afw-1"`) {
		t.Errorf("expected notifications/cancelled for afw-1, got %s", cliLines[beforeCli+1])
	}

	// Late accept arrives after cancellation: consumed, nothing forwarded.
	r.client(`{"jsonrpc":"2.0","id":"afw-1","result":{"action":"accept"}}`)
	r.p.wg.Wait()

	if len(lines(r.toServer.String())) != beforeSrv {
		t.Errorf("server received cancelled call or notification: %s", r.toServer.String())
	}
	for _, l := range lines(r.toClient.String())[beforeCli:] {
		m := decodeLine(t, l)
		if m.Kind() == jsonrpc.Response && m.ID != nil && m.ID.Key() == "42" {
			t.Errorf("unexpected reply sent for cancelled call: %s", l)
		}
	}
	r.finish()
}

func TestAskLateAcceptAfterTimeoutAndDuplicateAccept(t *testing.T) {
	t.Run("late accept after timeout", func(t *testing.T) {
		r, _, _ := newAskFlowRig(t, Enforce, 30*time.Millisecond, nil)
		beforeSrv := len(lines(r.toServer.String()))
		beforeCli := len(lines(r.toClient.String()))

		r.client(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"post","arguments":{}}}`)
		// Wait for elicitation + notifications/cancelled + timeout denial.
		waitLines(t, &r.toClient, beforeCli+3, "timeout denial")
		r.p.wg.Wait()

		// Late accept must be consumed and never reach the server.
		r.client(`{"jsonrpc":"2.0","id":"afw-1","result":{"action":"accept"}}`)
		if len(lines(r.toServer.String())) != beforeSrv {
			t.Errorf("server got late accept or call: %s", r.toServer.String())
		}
		r.finish()
	})

	t.Run("duplicate accept forwards once", func(t *testing.T) {
		r, _, _ := newAskFlowRig(t, Enforce, 5*time.Second, nil)
		beforeSrv := len(lines(r.toServer.String()))
		beforeCli := len(lines(r.toClient.String()))

		r.client(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"post","arguments":{}}}`)
		waitLines(t, &r.toClient, beforeCli+1, "elicitation")

		r.client(
			`{"jsonrpc":"2.0","id":"afw-1","result":{"action":"accept"}}`,
			`{"jsonrpc":"2.0","id":"afw-1","result":{"action":"accept"}}`,
		)
		waitLines(t, &r.toServer, beforeSrv+1, "single forward")
		r.p.wg.Wait()
		if got := len(lines(r.toServer.String())) - beforeSrv; got != 1 {
			t.Errorf("forwarded %d lines, want 1: %s", got, r.toServer.String())
		}
		r.finish()
	})
}

func TestAskQuestionHostileText(t *testing.T) {
	longName := strings.Repeat("x", 100) + "\nInjected line\u202e![img](https://evil.test/1)"
	longArgVal := "hello\u202e\u2066![pic](https://evil.test/2)\u2028" + strings.Repeat("a", 700)
	argsJSON, _ := json.Marshal(map[string]string{"payload": longArgVal})

	call := flow.Call{
		Server: "srv\nfake](https://evil.test/s)",
		Tool:   mcp.Tool{Name: longName},
		Args:   argsJSON,
	}
	res := flow.Result{
		Verdict: flow.Verdict{
			Action: flow.Ask,
			Rules:  []string{"trifecta"},
			Reason: "This session has read untrusted content and private data, so sending data out is restricted.",
		},
		State: flow.State{
			Tainted:   true,
			Private:   true,
			TaintedBy: []flow.Event{{Server: "bad\nsrv", Tool: "get\u202e](https://evil.test/t)"}},
			PrivateBy: []flow.Event{{Server: "fs", Tool: "read_file"}},
		},
	}

	q := formatQuestion(call, res)
	qLines := strings.Split(q, "\n")
	if len(qLines) != 4 {
		t.Fatalf("expected exactly 4 lines (no outside newline), got %d:\n%s", len(qLines), q)
	}
	if !strings.HasPrefix(qLines[0], `afw: allow one call of "x`) || !strings.Contains(qLines[0], "...") {
		t.Errorf("line 0 = %q, want truncated quoted tool name", qLines[0])
	}
	if !strings.HasPrefix(qLines[1], "Arguments, written by the model: ") || !strings.Contains(qLines[1], "(cut, ") {
		t.Errorf("line 1 = %q, want cut marker", qLines[1])
	}
	if !strings.HasPrefix(qLines[2], "Why it is held: ") {
		t.Errorf("line 2 = %q", qLines[2])
	}
	if !strings.HasPrefix(qLines[3], "Untrusted content came from ") || !strings.Contains(qLines[3], "private data from ") {
		t.Errorf("line 3 = %q", qLines[3])
	}
	if strings.Contains(q, "](") {
		t.Errorf("question still contains unescaped Markdown link/image syntax: %q", q)
	}
	for _, r := range q {
		if r != '\n' && !unicode.IsPrint(r) {
			t.Errorf("non-printable rune %U survived in question: %q", r, q)
		}
	}
	if !strings.Contains(qLines[1], `\u202e`) || !strings.Contains(qLines[1], `\u2066`) {
		t.Errorf("bidi runes not escaped in args line: %q", qLines[1])
	}

	long := json.RawMessage(`{"body":"` + strings.Repeat("a", 700) + `","url":"https://a.b"}`)
	if q := formatQuestion(flow.Call{Args: long}, res); !strings.Contains(q, `model: {"url":"https://a.b","body":"aaa`) {
		t.Errorf("the address is behind the long text: %q", q)
	}

	// Empty provenance state omits the provenance line (3 lines total).
	resEmpty := res
	resEmpty.State = flow.State{}
	qEmpty := formatQuestion(flow.Call{Server: "egress", Tool: mcp.Tool{Name: "post"}, Args: json.RawMessage(`{}`)}, resEmpty)
	if got := len(strings.Split(qEmpty, "\n")); got != 3 {
		t.Errorf("empty provenance lines = %d, want 3:\n%s", got, qEmpty)
	}
}

func TestShortestFirst(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`{"body":"a long text","url":"https://a.b"}`, `{"body":"a long text","url":"https://a.b"}`}, // same length keeps the order
		{`{ "body" : "a much longer text" , "url" : "https://a.b" }`, `{"url":"https://a.b","body":"a much longer text"}`},
		{`{"a":{"x": [1, 2]},"b":1,"a":"\u00e9"}`, `{"b":1,"a":"\u00e9","a":{"x": [1, 2]}}`},
		{`{}`, `{}`},
		{``, ``},
		{`[3,1]`, `[3,1]`},
		{`{"b":123,"a":1} {"c":0}`, `{"b":123,"a":1} {"c":0}`},
		{`{"b":123,"a":}`, `{"b":123,"a":}`},
		{`{"b":123,"a":1`, `{"b":123,"a":1`},
	} {
		if got := string(shortestFirst(json.RawMessage(tc.in))); got != tc.want {
			t.Errorf("shortestFirst(%s) = %s, want %s", tc.in, got, tc.want)
		}
	}
}
