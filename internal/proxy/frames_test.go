package proxy

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
)

// dupKeys is invalid on purpose: Go reads "method" and "METHOD" as one key.
const dupKeys = `{"jsonrpc":"2.0","id":1,"method":"SECRET-TOKEN","METHOD":"x"}`

func TestInvalidLines(t *testing.T) {
	tests := []struct {
		name       string
		mode       Mode
		wantServer []string
		wantLog    bool
	}{
		{"enforce drops", Enforce, []string{pingReq}, true},
		{"monitor forwards the raw bytes", Monitor, []string{dupKeys, pingReq}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t, tt.mode, nil)
			r.client(dupKeys, pingReq)
			if got := lines(r.toServer.String()); !equal(got, tt.wantServer) {
				t.Errorf("server got %q, want %q", got, tt.wantServer)
			}
			if tt.wantLog {
				assertLogged(t, r, "frame.drop", "SECRET-TOKEN")
				for _, e := range r.events() {
					if !strings.Contains(e["detail"], "sha256:") || !strings.Contains(e["detail"], "len=") {
						t.Errorf("detail lacks hash and length: %v", e)
					}
				}
			}
			r.finish()
		})
	}
}

func TestLineTooLong(t *testing.T) {
	long := `{"jsonrpc":"2.0","id":1,"method":"` + strings.Repeat("a", 300) + `"}`
	for _, mode := range []Mode{Enforce, Monitor} {
		t.Run(mode.String(), func(t *testing.T) {
			r := newRig(t, mode, nil) // the rig's limit is 200 bytes
			r.client(long, pingReq)
			if got := lines(r.toServer.String()); !equal(got, []string{pingReq}) {
				t.Errorf("server got %q", got)
			}
			assertLogged(t, r, "frame.drop", "")
		})
	}
}

func TestReservedServerIDs(t *testing.T) {
	tests := []struct {
		name string
		id   string
	}{
		{"plain", `"afw-1"`},
		{"escaped spelling of the same string", `"afw-1"`},
	}
	for _, tt := range tests {
		line := `{"jsonrpc":"2.0","id":` + tt.id + `,"method":"sampling/createMessage"}`
		t.Run("enforce "+tt.name, func(t *testing.T) {
			r := newRig(t, Enforce, nil)
			r.server(line)
			if r.toClient.String() != "" {
				t.Errorf("client got %q", r.toClient.String())
			}
			got := r.toServer.String()
			if !strings.Contains(got, "-32600") || !strings.Contains(got, `"id":`+tt.id) {
				t.Errorf("server got %q, want a -32600 error", got)
			}
			assertLogged(t, r, "frame.drop", "")
			assertProtocol(t, "server input", got)
		})
		t.Run("monitor "+tt.name, func(t *testing.T) {
			r := newRig(t, Monitor, nil)
			r.server(line)
			if got := lines(r.toClient.String()); !equal(got, []string{line}) {
				t.Errorf("client got %q", got)
			}
			if r.toServer.String() != "" {
				t.Errorf("server got %q", r.toServer.String())
			}
		})
	}
	t.Run("a client request with an afw- id is the client's own business", func(t *testing.T) {
		r := newRig(t, Enforce, nil)
		line := `{"jsonrpc":"2.0","id":"afw-1","method":"ping"}`
		r.client(line)
		if got := lines(r.toServer.String()); !equal(got, []string{line}) {
			t.Errorf("server got %q", got)
		}
	})
}

func TestOwnRequestResponses(t *testing.T) {
	r := newRig(t, Enforce, nil)
	type answer struct {
		m   *jsonrpc.Message
		err error
	}
	ask := func() chan answer {
		ch := make(chan answer, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			m, err := r.p.askClient(ctx, "elicitation/create", map[string]any{"message": "ok?"})
			ch <- answer{m, err}
		}()
		return ch
	}
	waitLines := func(n int) []string {
		for i := 0; i < 500; i++ {
			if l := lines(r.toClient.String()); len(l) >= n {
				return l
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("proxy never sent its request")
		return nil
	}

	first := ask()
	sent := waitLines(1)[0]
	if !strings.Contains(sent, `"id":"afw-1"`) || !strings.Contains(sent, `"method":"elicitation/create"`) {
		t.Fatalf("request line = %s", sent)
	}
	// An escaped spelling of the id still finds the waiting request.
	r.client(`{"jsonrpc":"2.0","id":"afw-1","result":{"action":"accept"}}`)
	a := <-first
	if a.err != nil || !strings.Contains(string(a.m.Result), "accept") {
		t.Fatalf("answer = %+v", a)
	}
	if r.toServer.String() != "" {
		t.Errorf("the client's answer reached the server: %q", r.toServer.String())
	}

	// An unissued afw- id is forwarded like any response, while a duplicate or
	// late answer to an id the proxy already issued (afw-1) is always consumed.
	stray := `{"jsonrpc":"2.0","id":"afw-99","result":{}}`
	dup := `{"jsonrpc":"2.0","id":"afw-1","result":{}}`
	r.client(stray, dup)
	if got := lines(r.toServer.String()); !equal(got, []string{stray}) {
		t.Errorf("server got %q, want %q", got, []string{stray})
	}
	r.finish()
}

func TestAskClientEnds(t *testing.T) {
	t.Run("context", func(t *testing.T) {
		r := newRig(t, Enforce, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		if _, err := r.p.askClient(ctx, "x", nil); err == nil {
			t.Fatal("want an error")
		}
		if len(r.p.own.m) != 0 {
			t.Error("request left registered")
		}
	})
	t.Run("proxy closing", func(t *testing.T) {
		r := newRig(t, Enforce, nil)
		go func() { time.Sleep(30 * time.Millisecond); close(r.p.quit) }()
		if _, err := r.p.askClient(context.Background(), "x", nil); err != errProxyClosed {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestInspectorSeesPendingRequests(t *testing.T) {
	var got []*Pending
	insp := fakeInspector{s2c: func(m *jsonrpc.Message, req *Pending) Decision {
		got = append(got, req)
		return Decision{}
	}}
	r := newRig(t, Enforce, insp)
	r.client(
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"add","arguments":{"a":1}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/list"}`,
	)
	if r.p.c2s.len() != 2 {
		t.Fatalf("pending = %d, want 2", r.p.c2s.len())
	}
	r.server(
		`{"jsonrpc":"2.0","id":7,"result":{}}`,
		`{"jsonrpc":"2.0","id":8,"result":{"tools":[]}}`,
		`{"jsonrpc":"2.0","id":7,"result":{}}`,  // second answer to the same id
		`{"jsonrpc":"2.0","id":99,"result":{}}`, // never asked
	)
	// In enforce mode a response to nothing pending never reaches the
	// inspector or the client: checks on responses rely on knowing the call.
	if len(got) != 2 {
		t.Fatalf("inspector saw %d messages, want 2", len(got))
	}
	if got[0] == nil || got[0].Method != "tools/call" || got[0].Tool != "add" || got[0].ID.Key() != "7" || got[0].Time.IsZero() {
		t.Errorf("first = %+v", got[0])
	}
	if got[1] == nil || got[1].Method != "tools/list" || got[1].Tool != "" {
		t.Errorf("second = %+v", got[1])
	}
	if r.p.c2s.len() != 0 {
		t.Errorf("pending not emptied: %d", r.p.c2s.len())
	}
}

func TestUnmatchedResponseInMonitorReachesInspector(t *testing.T) {
	var got []*Pending
	insp := fakeInspector{s2c: func(m *jsonrpc.Message, req *Pending) Decision {
		got = append(got, req)
		return Decision{}
	}}
	r := newRig(t, Monitor, insp)
	r.server(`{"jsonrpc":"2.0","id":99,"result":{}}`)
	if len(got) != 1 || got[0] != nil {
		t.Fatalf("got %v, want one call with no request", got)
	}
}

func TestPendingTableFull(t *testing.T) {
	tb := newPendingTable()
	tb.max = 2
	for i, want := range []bool{true, true, false} {
		m := &jsonrpc.Message{}
		if err := m.UnmarshalJSON([]byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"x"}`, i))); err != nil {
			t.Fatal(err)
		}
		if got := tb.add(m); got != want {
			t.Errorf("add %d = %v, want %v", i, got, want)
		}
	}
}

func TestServerRequestsArePending(t *testing.T) {
	r := newRig(t, Enforce, nil)
	r.server(`{"jsonrpc":"2.0","id":"s1","method":"roots/list"}`)
	if r.p.s2c.len() != 1 {
		t.Fatalf("s2c pending = %d", r.p.s2c.len())
	}
	r.client(`{"jsonrpc":"2.0","id":"s1","result":{"roots":[]}}`)
	if r.p.s2c.len() != 0 {
		t.Errorf("s2c pending = %d after the answer", r.p.s2c.len())
	}
	r.finish()
}

func TestReplacedRequestIsTracked(t *testing.T) {
	insp := fakeInspector{c2s: func(m *jsonrpc.Message) Decision {
		id := jsonrpc.NewNumberID(2)
		return ReplaceWith(&jsonrpc.Message{JSONRPC: "2.0", ID: &id, Method: "tools/list"})
	}}
	r := newRig(t, Enforce, insp)
	r.client(pingReq)
	if p := r.p.c2s.take(jsonrpc.NewNumberID(2)); p == nil || p.Method != "tools/list" {
		t.Errorf("replacement not tracked: %+v", p)
	}
}
