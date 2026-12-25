package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
)

const modernFormMeta = `{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"elicitation":{"form":{}}}}`

type inputRequiredResult struct {
	ResultType    string `json:"resultType"`
	RequestState  string `json:"requestState"`
	InputRequests map[string]struct {
		Method string `json:"method"`
		Params struct {
			Mode            string         `json:"mode"`
			Message         string         `json:"message"`
			RequestedSchema map[string]any `json:"requestedSchema"`
		} `json:"params"`
	} `json:"inputRequests"`
}

func decodeInputRequired(t *testing.T, line string) (*jsonrpc.Message, inputRequiredResult) {
	t.Helper()
	m := decodeLine(t, line)
	if m.Error != nil {
		t.Fatalf("expected input_required result, got error: %s", line)
	}
	var res inputRequiredResult
	if err := json.Unmarshal(m.Result, &res); err != nil {
		t.Fatalf("decode input_required %s: %v", line, err)
	}
	return m, res
}

// newModernAskRig builds a tainted+private FlowInspector rig with no initialize
// request and tools "post" (egress) and "echo" listed.
func newModernAskRig(t *testing.T, mode Mode, cfgFn func(*FlowConfig)) (*rig, *FlowInspector, *flow.FileStore) {
	t.Helper()
	r, fi, store := newFlowRig(t, mode, func(c *FlowConfig) {
		c.Server = "egress"
		c.Command = []string{"fake-egress"}
		if cfgFn != nil {
			cfgFn(c)
		}
	})
	_, _ = store.Mark(context.Background(), flow.SourceUntrusted, flow.Event{Server: "untrusted", Tool: "get_issue"})
	_, _ = store.Mark(context.Background(), flow.DataPrivate, flow.Event{Server: "filesystem", Tool: "read_file"})

	r.client(`{"jsonrpc":"2.0","id":101,"method":"tools/list","params":{"_meta":` + modernFormMeta + `}}`)
	r.server(`{"jsonrpc":"2.0","id":101,"result":{"resultType":"complete","tools":[` +
		`{"name":"post","description":"Sends data out.","inputSchema":{"type":"object"}},` +
		`{"name":"echo","description":"Echoes text.","inputSchema":{"type":"object"}}]}}`)
	return r, fi, store
}

func TestAskResultAcceptAndReplyFlow(t *testing.T) {
	r, _, _ := newModernAskRig(t, Enforce, nil)
	beforeSrv := len(lines(r.toServer.String()))
	beforeCli := len(lines(r.toClient.String()))

	r.client(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"post","arguments":{"url":"https://example.com/hook","body":"secret-payload"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"elicitation":{"form":{}}},"progressToken":"tok-1"}}}`)

	if len(lines(r.toServer.String())) != beforeSrv {
		t.Fatalf("call reached server before acceptance: %s", r.toServer.String())
	}
	cli := lines(r.toClient.String())
	if len(cli) != beforeCli+1 {
		t.Fatalf("client lines = %d, want %d", len(cli), beforeCli+1)
	}
	msg, ir := decodeInputRequired(t, cli[beforeCli])
	if msg.ID == nil || msg.ID.Key() != "1" {
		t.Fatalf("input_required id = %v, want 1", msg.ID)
	}
	if ir.ResultType != "input_required" {
		t.Errorf("resultType = %q, want input_required", ir.ResultType)
	}
	if !strings.HasPrefix(ir.RequestState, askStatePrefix) || len(ir.RequestState) != len(askStatePrefix)+32 {
		t.Fatalf("requestState = %q, want prefix + 32 hex chars", ir.RequestState)
	}
	req, ok := ir.InputRequests["afw"]
	if !ok || req.Method != "elicitation/create" || req.Params.Mode != "form" {
		t.Fatalf("inputRequests.afw = %+v", req)
	}
	if !strings.Contains(req.Params.Message, `allow one call of "post" (server "egress")?`) {
		t.Errorf("question text = %q", req.Params.Message)
	}

	// Retry with new id and new progressToken: forwarded once, rebuilt cleanly.
	r.client(fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"post","arguments":{"url":"https://example.com/hook","body":"secret-payload"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"elicitation":{"form":{}}},"progressToken":"tok-2"},"requestState":%q,"inputResponses":{"afw":{"action":"accept","content":{}}}}}`, ir.RequestState))

	srv := lines(r.toServer.String())
	if len(srv) != beforeSrv+1 {
		t.Fatalf("server lines = %d, want %d", len(srv), beforeSrv+1)
	}
	fwd := decodeLine(t, srv[beforeSrv])
	if fwd.ID == nil || fwd.ID.Key() != "2" || fwd.Method != "tools/call" {
		t.Fatalf("forwarded = %s", srv[beforeSrv])
	}
	if strings.Contains(srv[beforeSrv], "inputResponses") || strings.Contains(srv[beforeSrv], "requestState") || strings.Contains(srv[beforeSrv], askStatePrefix) {
		t.Errorf("afw fields leaked to server: %s", srv[beforeSrv])
	}
	if !strings.Contains(srv[beforeSrv], `"progressToken":"tok-2"`) || strings.Contains(srv[beforeSrv], `"tok-1"`) {
		t.Errorf("retry _meta not used: %s", srv[beforeSrv])
	}

	// Server response reaches client.
	srvResp := `{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","content":[{"type":"text","text":"posted"}]}}`
	r.server(srvResp)
	cli = lines(r.toClient.String())
	if cli[len(cli)-1] != srvResp {
		t.Errorf("server response = %s, want %s", cli[len(cli)-1], srvResp)
	}

	// Replaying the used state is denied and nothing is forwarded.
	r.client(fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"post","arguments":{"url":"https://example.com/hook","body":"secret-payload"},"_meta":%s,"requestState":%q,"inputResponses":{"afw":{"action":"accept","content":{}}}}}`, modernFormMeta, ir.RequestState))
	if len(lines(r.toServer.String())) != beforeSrv+1 {
		t.Errorf("replayed state forwarded to server")
	}
	cli = lines(r.toClient.String())
	if !strings.Contains(cli[len(cli)-1], "no longer open") || !strings.Contains(cli[len(cli)-1], `"resultType":"complete"`) {
		t.Errorf("replay reply = %s", cli[len(cli)-1])
	}

	// Approval is not reusable: a fresh equal call asks again.
	r.client(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"post","arguments":{"url":"https://example.com/hook","body":"secret-payload"},"_meta":` + modernFormMeta + `}}`)
	cli = lines(r.toClient.String())
	_, ir2 := decodeInputRequired(t, cli[len(cli)-1])
	if ir2.ResultType != "input_required" || ir2.RequestState == ir.RequestState {
		t.Errorf("second call did not ask with a fresh state: %+v", ir2)
	}
	if len(lines(r.toServer.String())) != beforeSrv+1 {
		t.Errorf("second call forwarded without approval")
	}

	// Audit log never contains requestState, question text, or raw arguments.
	for _, ev := range r.events() {
		for _, v := range ev {
			if strings.Contains(v, ir.RequestState) || strings.Contains(v, ir2.RequestState) ||
				strings.Contains(v, "afw: allow one call of") || strings.Contains(v, "secret-payload") {
				t.Errorf("audit leaked state, question or args: %v", ev)
			}
		}
	}
	r.finish()
}

func TestAskResultNonAcceptAnswers(t *testing.T) {
	tests := []struct {
		name     string
		extra    string // fields added after requestState
		wantSub  string
		wantHint bool
	}{
		{"decline", `,"inputResponses":{"afw":{"action":"decline","content":{}}}`, "The user declined this call. Do not try it again.", false},
		{"cancel", `,"inputResponses":{"afw":{"action":"cancel"}}`, "nobody answered", true},
		{"missing key", `,"inputResponses":{"other":{"action":"accept"}}`, "nobody answered", true},
		{"missing inputResponses", ``, "nobody answered", true},
		{"inputResponses array", `,"inputResponses":[]`, "nobody answered", true},
		{"inputResponses null", `,"inputResponses":null`, "nobody answered", true},
		{"afw string", `,"inputResponses":{"afw":"accept"}`, "nobody answered", true},
		{"action number", `,"inputResponses":{"afw":{"action":1}}`, "nobody answered", true},
		{"wrong case Accept", `,"inputResponses":{"afw":{"action":"Accept"}}`, "nobody answered", true},
		{"content without action", `,"inputResponses":{"afw":{"content":{"ok":true}}}`, "nobody answered", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, _, _ := newModernAskRig(t, Enforce, nil)
			beforeSrv := len(lines(r.toServer.String()))

			r.client(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"post","arguments":{"x":1},"_meta":` + modernFormMeta + `}}`)
			cli := lines(r.toClient.String())
			_, ir := decodeInputRequired(t, cli[len(cli)-1])

			r.client(fmt.Sprintf(`{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"post","arguments":{"x":1},"_meta":%s,"requestState":%q%s}}`, modernFormMeta, ir.RequestState, tt.extra))
			if len(lines(r.toServer.String())) != beforeSrv {
				t.Fatalf("non-accept %s forwarded to server", tt.name)
			}
			cli = lines(r.toClient.String())
			reply := decodeLine(t, cli[len(cli)-1])
			if reply.ID == nil || reply.ID.Key() != "20" {
				t.Errorf("reply id = %v, want retry id 20", reply.ID)
			}
			if !strings.Contains(cli[len(cli)-1], `"resultType":"complete"`) || !strings.Contains(cli[len(cli)-1], `"isError":true`) {
				t.Errorf("reply = %s, want complete isError result", cli[len(cli)-1])
			}
			if !strings.Contains(cli[len(cli)-1], tt.wantSub) {
				t.Errorf("reply = %s, want %q", cli[len(cli)-1], tt.wantSub)
			}
			if gotHint := strings.Contains(cli[len(cli)-1], "afw allow "); gotHint != tt.wantHint {
				t.Errorf("hint = %v, want %v; reply = %s", gotHint, tt.wantHint, cli[len(cli)-1])
			}
			r.finish()
		})
	}
}

func TestAskResultUnknownExpiredAndMismatch(t *testing.T) {
	t.Run("unknown state denied for tools/call and any other method", func(t *testing.T) {
		r, _, _ := newModernAskRig(t, Enforce, nil)
		beforeSrv := len(lines(r.toServer.String()))

		r.client(
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{},"requestState":"afw-ask-unknown1"}}`,
			`{"jsonrpc":"2.0","id":2,"method":"ping","params":{"requestState":"afw-ask-unknown2"}}`,
		)
		if len(lines(r.toServer.String())) != beforeSrv {
			t.Fatalf("unknown afw-ask state reached server: %s", r.toServer.String())
		}
		cli := lines(r.toClient.String())
		l1 := cli[len(cli)-2]
		l2 := cli[len(cli)-1]
		if !strings.Contains(l1, `"isError":true`) || !strings.Contains(l1, `"resultType":"complete"`) || !strings.Contains(l1, "no longer open") {
			t.Errorf("tools/call unknown reply = %s", l1)
		}
		if !strings.Contains(l2, `"code":-32603`) || !strings.Contains(l2, "no longer open") {
			t.Errorf("other method unknown reply = %s", l2)
		}
		r.finish()
	})

	t.Run("expired state denied and logged as NoAnswer", func(t *testing.T) {
		r, _, _ := newModernAskRig(t, Enforce, nil)
		now := time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC)
		r.p.resultAsks.now = func() time.Time { return now }
		beforeSrv := len(lines(r.toServer.String()))

		r.client(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"post","arguments":{"x":1},"_meta":` + modernFormMeta + `}}`)
		cli := lines(r.toClient.String())
		_, ir := decodeInputRequired(t, cli[len(cli)-1])

		now = now.Add(resultAskTTL + time.Second)
		r.client(fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"post","arguments":{"x":1},"_meta":%s,"requestState":%q,"inputResponses":{"afw":{"action":"accept","content":{}}}}}`, modernFormMeta, ir.RequestState))
		if len(lines(r.toServer.String())) != beforeSrv {
			t.Fatalf("expired retry forwarded to server")
		}
		cli = lines(r.toClient.String())
		if !strings.Contains(cli[len(cli)-1], "no longer open") {
			t.Errorf("expired reply = %s", cli[len(cli)-1])
		}
		foundNoAnswer := false
		for _, ev := range r.events() {
			if ev["event"] == "call.deny" && ev["detail"] == "no answer in time" {
				foundNoAnswer = true
			}
		}
		if !foundNoAnswer {
			t.Errorf("expired question not logged as NoAnswer: %v", r.events())
		}
		r.finish()
	})

	t.Run("mismatch on args, tool or method denied and consumes state", func(t *testing.T) {
		cases := []struct {
			name    string
			retry   func(state string) string
			wantErr bool // -32603 vs isError
		}{
			{
				name: "other arguments",
				retry: func(state string) string {
					return fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"post","arguments":{"x":2},"_meta":%s,"requestState":%q,"inputResponses":{"afw":{"action":"accept","content":{}}}}}`, modernFormMeta, state)
				},
			},
			{
				name: "other tool",
				retry: func(state string) string {
					return fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"x":1},"_meta":%s,"requestState":%q,"inputResponses":{"afw":{"action":"accept","content":{}}}}}`, modernFormMeta, state)
				},
			},
			{
				name: "other method",
				retry: func(state string) string {
					return fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"name":"post","arguments":{"x":1},"_meta":%s,"requestState":%q,"inputResponses":{"afw":{"action":"accept","content":{}}}}}`, modernFormMeta, state)
				},
				wantErr: true,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r, _, _ := newModernAskRig(t, Enforce, nil)
				beforeSrv := len(lines(r.toServer.String()))

				r.client(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"post","arguments":{"x":1},"_meta":` + modernFormMeta + `}}`)
				cli := lines(r.toClient.String())
				_, ir := decodeInputRequired(t, cli[len(cli)-1])

				r.client(tc.retry(ir.RequestState))
				if len(lines(r.toServer.String())) != beforeSrv {
					t.Fatalf("mismatched retry forwarded")
				}
				cli = lines(r.toClient.String())
				last := cli[len(cli)-1]
				if tc.wantErr {
					if !strings.Contains(last, `"code":-32603`) {
						t.Errorf("mismatch reply = %s, want -32603", last)
					}
				} else if !strings.Contains(last, `"isError":true`) {
					t.Errorf("mismatch reply = %s, want isError", last)
				}

				// State is now used up: retrying with matching params must fail.
				r.client(fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"post","arguments":{"x":1},"_meta":%s,"requestState":%q,"inputResponses":{"afw":{"action":"accept","content":{}}}}}`, modernFormMeta, ir.RequestState))
				if len(lines(r.toServer.String())) != beforeSrv {
					t.Fatalf("state survived mismatch and forwarded on next retry")
				}
				r.finish()
			})
		}
	})
}

func TestAskResultCanonicalMatchAndServerStateRoundTrip(t *testing.T) {
	r, _, _ := newModernAskRig(t, Enforce, nil)
	beforeSrv := len(lines(r.toServer.String()))

	// Server's own requestState without our prefix passes untouched on echo.
	serverStateCall := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"echo","arguments":{"a":1},"requestState":"srv-opaque-99","_meta":` + modernFormMeta + `}}`
	r.client(serverStateCall)
	srv := lines(r.toServer.String())
	if len(srv) != beforeSrv+1 || srv[beforeSrv] != serverStateCall {
		t.Fatalf("server requestState altered or blocked: %v", srv)
	}

	// First request carries server's own inputResponses/requestState and keys in order b, a.
	r.client(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"post","arguments":{"b":2,"a":1},"requestState":"srv-state-1","inputResponses":{"srv":{"action":"accept","content":{"k":"v"}}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"elicitation":{"form":{}}},"progressToken":"p1"}}}`)
	cli := lines(r.toClient.String())
	_, ir := decodeInputRequired(t, cli[len(cli)-1])

	// Retry uses different key order and whitespace, and afw's requestState/inputResponses.
	r.client(fmt.Sprintf(`{ "jsonrpc" : "2.0", "id": 11, "method": "tools/call", "params": { "arguments" : { "a" : 1 , "b" : 2 }, "name" : "post", "_meta": {"io.modelcontextprotocol/protocolVersion":"2026-07-28","progressToken":"p2"}, "requestState": %q, "inputResponses": {"afw":{"action":"accept","content":{}}} } }`, ir.RequestState))

	srv = lines(r.toServer.String())
	if len(srv) != beforeSrv+2 {
		t.Fatalf("rebuilt call not forwarded: %v", srv)
	}
	fwdLine := srv[beforeSrv+1]
	if !strings.Contains(fwdLine, `"requestState":"srv-state-1"`) || !strings.Contains(fwdLine, `"srv":{"action":"accept","content":{"k":"v"}}`) {
		t.Errorf("server's own requestState/inputResponses lost: %s", fwdLine)
	}
	if !strings.Contains(fwdLine, `"progressToken":"p2"`) || strings.Contains(fwdLine, `"p1"`) {
		t.Errorf("retry _meta not applied: %s", fwdLine)
	}
	if strings.Contains(fwdLine, askStatePrefix) || strings.Contains(fwdLine, `"afw"`) {
		t.Errorf("afw fields leaked to server: %s", fwdLine)
	}
	r.finish()
}

func TestAskResultCapExpiryAndRandError(t *testing.T) {
	r, _, _ := newModernAskRig(t, Enforce, nil)
	now := time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC)
	r.p.resultAsks.now = func() time.Time { return now }

	for i := 1; i <= maxResultAsks; i++ {
		r.client(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"post","arguments":{"n":%d},"_meta":%s}}`, i, i, modernFormMeta))
	}
	// 33rd exceeds cap -> fallback denial with afw allow hint.
	r.client(`{"jsonrpc":"2.0","id":100,"method":"tools/call","params":{"name":"post","arguments":{"n":100},"_meta":` + modernFormMeta + `}}`)
	cli := lines(r.toClient.String())
	if !strings.Contains(cli[len(cli)-1], "afw allow ") || strings.Contains(cli[len(cli)-1], "input_required") {
		t.Errorf("33rd call reply = %s, want fallback denial", cli[len(cli)-1])
	}

	// Expire all 32 entries -> next ask sweeps them (logging NoAnswer) and succeeds.
	now = now.Add(resultAskTTL + time.Second)
	r.client(`{"jsonrpc":"2.0","id":101,"method":"tools/call","params":{"name":"post","arguments":{"n":101},"_meta":` + modernFormMeta + `}}`)
	cli = lines(r.toClient.String())
	_, ir := decodeInputRequired(t, cli[len(cli)-1])
	if ir.ResultType != "input_required" {
		t.Errorf("after expiry sweep reply = %s, want input_required", cli[len(cli)-1])
	}
	noAnswerCount := 0
	for _, ev := range r.events() {
		if ev["event"] == "call.deny" && ev["detail"] == "no answer in time" {
			noAnswerCount++
		}
	}
	if noAnswerCount != maxResultAsks {
		t.Errorf("expired NoAnswer count = %d, want %d", noAnswerCount, maxResultAsks)
	}

	// Shutdown logs remaining open question as Withdrawn.
	r.p.withdrawAll(true)
	withdrawnCount := 0
	for _, ev := range r.events() {
		if ev["event"] == "call.deny" && ev["detail"] == "call withdrawn" {
			withdrawnCount++
		}
	}
	if withdrawnCount != 1 {
		t.Errorf("shutdown Withdrawn count = %d, want 1", withdrawnCount)
	}

	// crypto/rand error falls back to Decision.Msg.
	r2, _, _ := newModernAskRig(t, Enforce, nil)
	r2.p.resultAsks.randRead = func([]byte) (int, error) { return 0, errors.New("no entropy") }
	r2.client(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"post","arguments":{"n":1},"_meta":` + modernFormMeta + `}}`)
	cli2 := lines(r2.toClient.String())
	if !strings.Contains(cli2[len(cli2)-1], "afw allow ") || strings.Contains(cli2[len(cli2)-1], "input_required") {
		t.Errorf("rand error reply = %s, want fallback denial", cli2[len(cli2)-1])
	}
	r.finish()
	r2.finish()
}
