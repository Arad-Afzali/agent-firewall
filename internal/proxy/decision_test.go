package proxy

import (
	"strings"
	"testing"

	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
)

// methodInspector acts on the method name, so one table can mix verdicts.
func methodInspector() Inspector {
	return fakeInspector{c2s: func(m *jsonrpc.Message) Decision {
		switch m.Method {
		case "drop":
			return DropMessage()
		case "replace":
			id := jsonrpc.NewNumberID(2)
			return ReplaceWith(&jsonrpc.Message{JSONRPC: "2.0", ID: &id, Method: "replaced"})
		case "answer":
			return AnswerWith(&jsonrpc.Message{JSONRPC: "2.0", ID: m.ID, Result: []byte(`{"answered":true}`)})
		}
		return Decision{}
	}}
}

const (
	pingReq   = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	dropReq   = `{"jsonrpc":"2.0","id":3,"method":"drop"}`
	replReq   = `{"jsonrpc":"2.0","id":2,"method":"replace"}`
	replaced  = `{"jsonrpc":"2.0","id":2,"method":"replaced"}`
	answerReq = `{"jsonrpc":"2.0","id":4,"method":"answer"}`
	answerRes = `{"jsonrpc":"2.0","id":4,"result":{"answered":true}}`
)

func TestDecisionsSingle(t *testing.T) {
	tests := []struct {
		name       string
		in         string
		wantServer []string
		wantClient []string
	}{
		{"forward keeps the exact bytes", `{ "jsonrpc":"2.0",  "id":1, "method":"ping" }`, []string{`{ "jsonrpc":"2.0",  "id":1, "method":"ping" }`}, nil},
		{"replace", replReq, []string{replaced}, nil},
		{"drop", dropReq, nil, nil},
		{"answer goes back to the sender", answerReq, nil, []string{answerRes}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t, Enforce, methodInspector())
			r.client(tt.in)
			if got := lines(r.toServer.String()); !equal(got, tt.wantServer) {
				t.Errorf("server got %q, want %q", got, tt.wantServer)
			}
			if got := lines(r.toClient.String()); !equal(got, tt.wantClient) {
				t.Errorf("client got %q, want %q", got, tt.wantClient)
			}
			r.finish()
		})
	}
}

func TestDecisionsInBatch(t *testing.T) {
	tests := []struct {
		name       string
		elems      []string
		wantServer []string
		wantClient []string
	}{
		{"all forward: original bytes", []string{pingReq, `{ "jsonrpc":"2.0","method":"note" }`},
			[]string{`[` + pingReq + `,{ "jsonrpc":"2.0","method":"note" }]`}, nil},
		{"drop removes one element", []string{pingReq, dropReq}, []string{`[` + pingReq + `]`}, nil},
		{"all dropped: no line", []string{dropReq, dropReq}, nil, nil},
		{"replace swaps one element", []string{pingReq, replReq}, []string{`[` + pingReq + `,` + replaced + `]`}, nil},
		{"answer is a separate line", []string{pingReq, answerReq}, []string{`[` + pingReq + `]`}, []string{answerRes}},
		{"only an answer", []string{answerReq}, nil, []string{answerRes}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t, Enforce, methodInspector())
			r.client("[" + strings.Join(tt.elems, ",") + "]")
			if got := lines(r.toServer.String()); !equal(got, tt.wantServer) {
				t.Errorf("server got %q, want %q", got, tt.wantServer)
			}
			if got := lines(r.toClient.String()); !equal(got, tt.wantClient) {
				t.Errorf("client got %q, want %q", got, tt.wantClient)
			}
			r.finish()
		})
	}
}

func TestMonitorNeverChangesTraffic(t *testing.T) {
	r := newRig(t, Monitor, methodInspector())
	r.client(dropReq, replReq, answerReq)
	want := []string{dropReq, replReq, answerReq}
	if got := lines(r.toServer.String()); !equal(got, want) {
		t.Errorf("server got %q, want %q", got, want)
	}
	if r.toClient.String() != "" {
		t.Errorf("client got %q", r.toClient.String())
	}
}

func TestBadDecisionsFailClosed(t *testing.T) {
	tests := []struct {
		name string
		d    Decision
	}{
		{"replace nil", Decision{Kind: Replace}},
		{"answer nil", Decision{Kind: Answer}},
		{"replace invalid message", ReplaceWith(&jsonrpc.Message{JSONRPC: "2.0"})},
		{"unknown kind", Decision{Kind: 99}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t, Enforce, fakeInspector{c2s: func(*jsonrpc.Message) Decision { return tt.d }})
			r.client(pingReq)
			if r.toServer.String() != "" || r.toClient.String() != "" {
				t.Errorf("something leaked: server %q client %q", r.toServer.String(), r.toClient.String())
			}
		})
	}
}

func TestPanicingInspector(t *testing.T) {
	boom := func(*jsonrpc.Message) Decision { panic("secret payload") }
	t.Run("enforce, client request: sender gets an error", func(t *testing.T) {
		r := newRig(t, Enforce, fakeInspector{c2s: boom})
		r.client(pingReq, `{"jsonrpc":"2.0","method":"note"}`)
		if r.toServer.String() != "" {
			t.Errorf("server got %q", r.toServer.String())
		}
		want := `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"afw: internal error, message blocked"}}`
		if got := lines(r.toClient.String()); !equal(got, []string{want}) {
			t.Errorf("client got %q, want %q", got, want)
		}
		r.finish()
		assertLogged(t, r, "inspector.panic", "secret payload")
	})
	t.Run("enforce, server request: server gets the error", func(t *testing.T) {
		r := newRig(t, Enforce, fakeInspector{s2c: func(*jsonrpc.Message, *Pending) Decision { panic("x") }})
		r.server(`{"jsonrpc":"2.0","id":"s1","method":"sampling/createMessage"}`)
		if r.toClient.String() != "" {
			t.Errorf("client got %q", r.toClient.String())
		}
		if got := r.toServer.String(); !strings.Contains(got, `"id":"s1"`) || !strings.Contains(got, "-32603") {
			t.Errorf("server got %q", got)
		}
	})
	t.Run("enforce, response: dropped silently", func(t *testing.T) {
		r := newRig(t, Enforce, fakeInspector{s2c: func(*jsonrpc.Message, *Pending) Decision { panic("x") }})
		r.server(`{"jsonrpc":"2.0","id":1,"result":{}}`)
		if r.toClient.String() != "" || r.toServer.String() != "" {
			t.Errorf("client %q server %q", r.toClient.String(), r.toServer.String())
		}
	})
	t.Run("monitor forwards unchanged", func(t *testing.T) {
		r := newRig(t, Monitor, fakeInspector{c2s: boom})
		r.client(pingReq)
		if got := lines(r.toServer.String()); !equal(got, []string{pingReq}) {
			t.Errorf("server got %q", got)
		}
		assertLogged(t, r, "inspector.panic", "secret payload")
	})
	t.Run("the next message still gets inspected", func(t *testing.T) {
		calls := 0
		r := newRig(t, Enforce, fakeInspector{c2s: func(*jsonrpc.Message) Decision {
			calls++
			if calls == 1 {
				panic("once")
			}
			return Decision{}
		}})
		r.client(pingReq, `{"jsonrpc":"2.0","id":5,"method":"ping"}`)
		if got := lines(r.toServer.String()); len(got) != 1 || !strings.Contains(got[0], `"id":5`) {
			t.Errorf("server got %q", got)
		}
	})
}

// assertLogged checks that an event was logged and its detail holds nothing
// of the secret.
func assertLogged(t *testing.T, r *rig, event, secret string) {
	t.Helper()
	found := false
	for _, e := range r.events() {
		if e["event"] == event {
			found = true
		}
		for _, v := range e {
			if secret != "" && strings.Contains(v, secret) {
				t.Errorf("audit event leaks %q: %v", secret, e)
			}
		}
	}
	if !found {
		t.Errorf("no %s event in %v", event, r.events())
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
