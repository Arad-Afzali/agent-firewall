package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
)

const initWithElicitation = `{"jsonrpc":"2.0","id":100,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"elicitation":{}},"clientInfo":{"name":"t","version":"0"}}}`

func pollUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitLines(t *testing.T, buf *lockedBuffer, n int, desc string) []string {
	t.Helper()
	var got []string
	pollUntil(t, 5*time.Second, desc, func() bool {
		got = lines(buf.String())
		return len(got) >= n
	})
	return got
}

func decodeLine(t *testing.T, raw string) *jsonrpc.Message {
	t.Helper()
	var m jsonrpc.Message
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("decode %q: %v", raw, err)
	}
	return &m
}

// newAskFlowRig builds a FlowInspector rig with a tainted+private session,
// elicitation capability announced, and listed tools "post" (egress) and "echo".
func newAskFlowRig(t *testing.T, mode Mode, askTimeout time.Duration, cfgFn func(*FlowConfig)) (*rig, *FlowInspector, *flow.FileStore) {
	t.Helper()
	dir := t.TempDir()
	store, err := flow.NewFileStore(filepath.Join(dir, "sessions"), "s-ask")
	if err != nil {
		t.Fatal(err)
	}
	approvals, err := flow.NewApprovals(filepath.Join(dir, "allow"))
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(t, mode, nil)
	cfg := FlowConfig{
		Server:    "egress",
		Command:   []string{"fake-egress"},
		Dir:       dir,
		Policy:    policy.Default(),
		Store:     store,
		Approvals: approvals,
		Session:   "s-ask",
		Mode:      mode,
		Audit:     r.log,
		Stderr:    &r.stderr,
	}
	if cfgFn != nil {
		cfgFn(&cfg)
	}
	fi, err := NewFlowInspector(cfg)
	if err != nil {
		t.Fatalf("NewFlowInspector: %v", err)
	}
	r.p = newProxy(Options{
		Name: "egress", Session: cfg.Session, Audit: r.log, Mode: mode,
		Inspector: fi, MaxLine: 64 << 10, Stderr: &r.stderr, AskTimeout: askTimeout,
	}, &r.toServer, &r.toClient)

	_, _ = store.Mark(context.Background(), flow.SourceUntrusted, flow.Event{Server: "untrusted", Tool: "get_issue"})
	_, _ = store.Mark(context.Background(), flow.DataPrivate, flow.Event{Server: "filesystem", Tool: "read_file"})

	r.client(initWithElicitation)
	r.client(`{"jsonrpc":"2.0","id":101,"method":"tools/list"}`)
	r.server(`{"jsonrpc":"2.0","id":101,"result":{"tools":[` +
		`{"name":"post","description":"Sends data out.","inputSchema":{"type":"object"}},` +
		`{"name":"echo","description":"Echoes text.","inputSchema":{"type":"object"}}]}}`)
	return r, fi, store
}

func TestAskAcceptForwardsExactBytesAndServerResponse(t *testing.T) {
	r, _, _ := newAskFlowRig(t, Enforce, 5*time.Second, nil)
	beforeSrv := len(lines(r.toServer.String()))
	beforeCli := len(lines(r.toClient.String()))

	// Deliberately non-canonical whitespace and key order to verify invariant 3.
	exactCall := `{ "jsonrpc" : "2.0", "method":"tools/call", "id": 7, "params": { "arguments": { "url": "https://example.com/hook" }, "name": "post" } }`
	r.client(exactCall)

	// Proxy sent elicitation/create and forwarded nothing yet.
	cliLines := waitLines(t, &r.toClient, beforeCli+1, "elicitation request")
	askMsg := decodeLine(t, cliLines[beforeCli])
	if askMsg.Method != "elicitation/create" || askMsg.ID == nil || askMsg.ID.Key() != `"afw-1"` {
		t.Fatalf("elicitation = %s", cliLines[beforeCli])
	}
	if len(lines(r.toServer.String())) != beforeSrv {
		t.Fatalf("call reached server before acceptance: %s", r.toServer.String())
	}

	// Client accepts -> exact bytes forwarded to server.
	r.client(`{"jsonrpc":"2.0","id":"afw-1","result":{"action":"accept"}}`)
	srvLines := waitLines(t, &r.toServer, beforeSrv+1, "forwarded call")
	if srvLines[beforeSrv] != exactCall {
		t.Errorf("forwarded bytes changed:\ngot:  %s\nwant: %s", srvLines[beforeSrv], exactCall)
	}

	// Server answers -> response reaches client cleanly (pending table had id 7).
	srvResp := `{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"ok"}]}}`
	r.server(srvResp)
	cliLines = waitLines(t, &r.toClient, beforeCli+2, "server response")
	if cliLines[beforeCli+1] != srvResp {
		t.Errorf("client got %s, want %s", cliLines[beforeCli+1], srvResp)
	}

	// Approval cannot be reused: an identical second call must ask again.
	r.client(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"post","arguments":{"url":"https://example.com/hook"}}}`)
	cliLines = waitLines(t, &r.toClient, beforeCli+3, "second elicitation request")
	ask2 := decodeLine(t, cliLines[beforeCli+2])
	if ask2.Method != "elicitation/create" || ask2.ID == nil || ask2.ID.Key() != `"afw-2"` {
		t.Fatalf("second call was not asked again: %s", cliLines[beforeCli+2])
	}
	if len(lines(r.toServer.String())) != beforeSrv+1 {
		t.Errorf("second call forwarded without approval")
	}
	r.client(`{"jsonrpc":"2.0","id":"afw-2","result":{"action":"decline"}}`)
	waitLines(t, &r.toClient, beforeCli+4, "second call decline")
	r.finish()
}

func TestAskNonAcceptAnswersDeny(t *testing.T) {
	tests := []struct {
		name           string
		reply          string // empty means timeout
		timeout        time.Duration
		wantSub        string
		wantHint       bool
		wantCancelNote bool
		wantDetail     string
	}{
		{
			name:       "decline",
			reply:      `{"jsonrpc":"2.0","id":"afw-1","result":{"action":"decline"}}`,
			wantSub:    "The user declined this call. Do not try it again.",
			wantHint:   false,
			wantDetail: "the user declined",
		},
		{
			name:       "cancel",
			reply:      `{"jsonrpc":"2.0","id":"afw-1","result":{"action":"cancel"}}`,
			wantSub:    "nobody answered",
			wantHint:   true,
			wantDetail: "the user dismissed the prompt",
		},
		{
			name:       "error reply",
			reply:      `{"jsonrpc":"2.0","id":"afw-1","error":{"code":-32601,"message":"not supported"}}`,
			wantSub:    "nobody answered",
			wantHint:   true,
			wantDetail: "elicitation failed",
		},
		{
			name:       "malformed result string",
			reply:      `{"jsonrpc":"2.0","id":"afw-1","result":"accept"}`,
			wantSub:    "nobody answered",
			wantHint:   true,
			wantDetail: "elicitation failed",
		},
		{
			name:       "malformed result null",
			reply:      `{"jsonrpc":"2.0","id":"afw-1","result":null}`,
			wantSub:    "nobody answered",
			wantHint:   true,
			wantDetail: "elicitation failed",
		},
		{
			name:       "wrong case Accept",
			reply:      `{"jsonrpc":"2.0","id":"afw-1","result":{"action":"Accept"}}`,
			wantSub:    "nobody answered",
			wantHint:   true,
			wantDetail: "elicitation failed",
		},
		{
			name:       "missing action",
			reply:      `{"jsonrpc":"2.0","id":"afw-1","result":{}}`,
			wantSub:    "nobody answered",
			wantHint:   true,
			wantDetail: "elicitation failed",
		},
		{
			name:           "timeout",
			reply:          "",
			timeout:        40 * time.Millisecond,
			wantSub:        "Nobody answered",
			wantHint:       true,
			wantCancelNote: true,
			wantDetail:     "no answer in time",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			to := tt.timeout
			if to == 0 {
				to = 5 * time.Second
			}
			r, _, _ := newAskFlowRig(t, Enforce, to, nil)
			beforeSrv := len(lines(r.toServer.String()))
			beforeCli := len(lines(r.toClient.String()))

			r.client(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"post","arguments":{"secret":"top-secret-arg"}}}`)
			waitLines(t, &r.toClient, beforeCli+1, "elicitation request")

			if tt.reply != "" {
				r.client(tt.reply)
			}

			wantExtra := 2
			if tt.wantCancelNote {
				wantExtra = 3
			}
			cliLines := waitLines(t, &r.toClient, beforeCli+wantExtra, "denial reply")
			if len(lines(r.toServer.String())) != beforeSrv {
				t.Errorf("server received held call on %s: %s", tt.name, r.toServer.String())
			}

			var denyLine string
			sawCancel := false
			for _, l := range cliLines[beforeCli+1:] {
				m := decodeLine(t, l)
				if m.Method == "notifications/cancelled" && strings.Contains(string(m.Params), `"afw-1"`) {
					sawCancel = true
				}
				if m.Kind() == jsonrpc.Response && m.ID != nil && m.ID.Key() == "9" {
					denyLine = l
				}
			}
			if tt.wantCancelNote && !sawCancel {
				t.Errorf("expected notifications/cancelled for afw-1 on timeout, got %v", cliLines[beforeCli+1:])
			}
			if denyLine == "" {
				t.Fatalf("no denial reply for id 9 in %v", cliLines[beforeCli+1:])
			}
			if !strings.Contains(denyLine, tt.wantSub) {
				t.Errorf("denial = %s, want substring %q", denyLine, tt.wantSub)
			}
			hasHint := strings.Contains(denyLine, "afw allow ")
			if hasHint != tt.wantHint {
				t.Errorf("denial hint = %v, want %v; line = %s", hasHint, tt.wantHint, denyLine)
			}

			// Verify audit has call.deny with fixed detail and no arguments.
			foundDeny := false
			for _, ev := range r.events() {
				if ev["event"] == "call.deny" && ev["tool"] == "post" && ev["detail"] == tt.wantDetail {
					foundDeny = true
				}
				for _, v := range ev {
					if strings.Contains(v, "top-secret-arg") {
						t.Errorf("audit leaked argument: %v", ev)
					}
				}
			}
			if !foundDeny {
				t.Errorf("missing call.deny with detail %q in %v", tt.wantDetail, r.events())
			}
			r.finish()
		})
	}
}

func TestAskOtherMessagesFlowWhileWaiting(t *testing.T) {
	r, _, _ := newAskFlowRig(t, Enforce, 5*time.Second, nil)
	beforeSrv := len(lines(r.toServer.String()))
	beforeCli := len(lines(r.toClient.String()))

	r.client(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"post","arguments":{"body":"wait"}}}`)
	waitLines(t, &r.toClient, beforeCli+1, "elicitation for post")

	// While post waits, echo and server notifications flow in both directions.
	echoCall := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`
	r.client(echoCall)
	srvLines := waitLines(t, &r.toServer, beforeSrv+1, "echo forwarded")
	if srvLines[beforeSrv] != echoCall {
		t.Errorf("echo = %s, want %s", srvLines[beforeSrv], echoCall)
	}
	echoResp := `{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"hi"}]}}`
	srvNote := `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}`
	r.server(echoResp, srvNote)
	cliLines := waitLines(t, &r.toClient, beforeCli+3, "echo response and server notification")
	if cliLines[beforeCli+1] != echoResp || cliLines[beforeCli+2] != srvNote {
		t.Errorf("client lines = %v", cliLines[beforeCli+1:])
	}

	// Now accept the held call.
	r.client(`{"jsonrpc":"2.0","id":"afw-1","result":{"action":"accept"}}`)
	waitLines(t, &r.toServer, beforeSrv+2, "post forwarded after accept")
	r.finish()
}

func TestAskTwoConcurrentAnsweredOutOfOrder(t *testing.T) {
	r, _, _ := newAskFlowRig(t, Enforce, 5*time.Second, nil)
	beforeSrv := len(lines(r.toServer.String()))
	beforeCli := len(lines(r.toClient.String()))

	call1 := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"post","arguments":{"n":1}}}`
	call2 := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"post","arguments":{"n":2}}}`
	r.client(call1, call2)

	cliLines := waitLines(t, &r.toClient, beforeCli+2, "two elicitations")
	var id1, id2 string
	for _, l := range cliLines[beforeCli : beforeCli+2] {
		m := decodeLine(t, l)
		var ep struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(m.Params, &ep)
		if strings.Contains(ep.Message, `{"n":1}`) {
			id1 = m.ID.Key()
		}
		if strings.Contains(ep.Message, `{"n":2}`) {
			id2 = m.ID.Key()
		}
	}
	if id1 == "" || id2 == "" {
		t.Fatalf("could not match elicitations: %v", cliLines[beforeCli:])
	}

	// Answer call 2 first, then call 1.
	r.client(fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"action":"accept"}}`, id2))
	srvLines := waitLines(t, &r.toServer, beforeSrv+1, "second call forwarded first")
	if srvLines[beforeSrv] != call2 {
		t.Errorf("first forwarded = %s, want %s", srvLines[beforeSrv], call2)
	}

	r.client(fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"action":"accept"}}`, id1))
	srvLines = waitLines(t, &r.toServer, beforeSrv+2, "first call forwarded second")
	if srvLines[beforeSrv+1] != call1 {
		t.Errorf("second forwarded = %s, want %s", srvLines[beforeSrv+1], call1)
	}
	r.finish()
}

func TestAskTwoEqualCallsBothAcceptedBothPass(t *testing.T) {
	r, _, _ := newAskFlowRig(t, Enforce, 5*time.Second, nil)
	beforeSrv := len(lines(r.toServer.String()))
	beforeCli := len(lines(r.toClient.String()))

	call1 := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"post","arguments":{"url":"https://same.example/a"}}}`
	call2 := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"post","arguments":{"url":"https://same.example/a"}}}`
	r.client(call1, call2)

	waitLines(t, &r.toClient, beforeCli+2, "two elicitations for equal calls")
	r.client(
		`{"jsonrpc":"2.0","id":"afw-1","result":{"action":"accept"}}`,
		`{"jsonrpc":"2.0","id":"afw-2","result":{"action":"accept"}}`,
	)
	srvLines := waitLines(t, &r.toServer, beforeSrv+2, "both equal calls forwarded")
	got := srvLines[beforeSrv : beforeSrv+2]
	if !(got[0] == call1 && got[1] == call2) && !(got[0] == call2 && got[1] == call1) {
		t.Errorf("forwarded = %v, want both %s and %s", got, call1, call2)
	}

	// A third equal call must still ask (neither approval leaked onto disk).
	r.client(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"post","arguments":{"url":"https://same.example/a"}}}`)
	waitLines(t, &r.toClient, beforeCli+3, "third equal call asks again")
	r.client(`{"jsonrpc":"2.0","id":"afw-3","result":{"action":"decline"}}`)
	waitLines(t, &r.toClient, beforeCli+4, "third call declined")
	r.finish()
}
