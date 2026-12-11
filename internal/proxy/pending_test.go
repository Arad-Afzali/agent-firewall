package proxy

import (
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
)

func req(id jsonrpc.ID) *jsonrpc.Message {
	return &jsonrpc.Message{JSONRPC: "2.0", ID: &id, Method: "ping"}
}

func TestIDKeyIsCanonical(t *testing.T) {
	str := func(raw string) jsonrpc.ID {
		var id jsonrpc.ID
		if err := id.UnmarshalJSON([]byte(raw)); err != nil {
			t.Fatal(err)
		}
		return id
	}
	same := [][2]string{
		{`"a"`, `"a"`},
		{`1`, `1.0`},
		{`1`, `1e0`},
		{`100`, `1E2`},
	}
	for _, p := range same {
		if idKey(str(p[0])) != idKey(str(p[1])) {
			t.Errorf("%s and %s should match", p[0], p[1])
		}
	}
	different := [][2]string{{`"1"`, `1`}, {`1`, `2`}, {`"a"`, `"b"`}}
	for _, p := range different {
		if idKey(str(p[0])) == idKey(str(p[1])) {
			t.Errorf("%s and %s should differ", p[0], p[1])
		}
	}
}

func TestPendingTable(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tb := newPendingTable()
	tb.now = func() time.Time { return now }

	tb.add(req(jsonrpc.NewNumberID(1)))
	tb.add(req(jsonrpc.NewStringID("x")))
	if p := tb.take(jsonrpc.NewNumberID(1)); p == nil || p.Method != "ping" {
		t.Fatalf("take = %+v", p)
	}
	if tb.take(jsonrpc.NewNumberID(1)) != nil {
		t.Error("second take should find nothing")
	}

	// An entry older than the TTL is not returned, even before a sweep.
	now = now.Add(pendingTTL + time.Second)
	if tb.take(jsonrpc.NewStringID("x")) != nil {
		t.Error("expired entry returned")
	}
}

func TestPendingSweepOnInsert(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tb := newPendingTable()
	tb.now = func() time.Time { return now }
	for i := int64(0); i < 100; i++ {
		tb.add(req(jsonrpc.NewNumberID(i)))
	}
	now = now.Add(pendingTTL + time.Minute)
	tb.add(req(jsonrpc.NewNumberID(1000)))
	if n := tb.len(); n != 1 {
		t.Errorf("len = %d after sweep, want 1", n)
	}
}
