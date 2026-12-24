package flow

import (
	"encoding/json"
	"testing"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

func TestApproveCallAndRevoke(t *testing.T) {
	a, err := NewApprovals(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	v := Verdict{Action: Ask, Rules: []string{"trifecta"}}
	call := func(args string) Call {
		return Call{Server: "s", Tool: mcp.Tool{Name: "post"}, Args: json.RawMessage(args)}
	}
	take := func(c Call, v Verdict) bool {
		t.Helper()
		ok, err := a.Take("s1", c, v)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	one, two := call(`{"n":1}`), call(`{"n":2}`)

	// With and without an earlier record of the call.
	if _, err := a.Ask("s1", one, v); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := a.ApproveCall("s1", one, v); err != nil {
			t.Fatal(err)
		}
		if take(two, v) || take(one, Verdict{Rules: []string{"hidden-tool"}}) {
			t.Fatal("the approval was good for another call or other rules")
		}
		if !take(one, v) || take(one, v) {
			t.Fatal("the approval must work exactly once")
		}
	}

	for _, c := range []Call{one, two} {
		if err := a.ApproveCall("s1", c, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Revoke("s1", one, v); err != nil {
		t.Fatal(err)
	}
	if take(one, v) {
		t.Error("a revoked approval still works")
	}
	if !take(two, v) {
		t.Error("Revoke removed the approval of another call")
	}
	if err := a.Revoke("s1", one, v); err != nil {
		t.Errorf("Revoke with no record: %v", err)
	}
}
