package flow

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

func testApprovalCall(args string) Call {
	return Call{Server: "web", Tool: mcp.Tool{Name: "post"}, Args: json.RawMessage(args)}
}

func writeCraftedRecord(t *testing.T, dir string, rec Request) {
	t.Helper()
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, rec.ID+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestApprovalsDirAndLifecycle(t *testing.T) {
	t.Setenv("AFW_HOME", t.TempDir())
	dir, err := ApprovalsDir()
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %v, err = %v", info, err)
	}
	if _, err := NewApprovals(""); err == nil {
		t.Fatal("NewApprovals('') succeeded")
	}

	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	a, _ := NewApprovals(dir)
	a.now = func() time.Time { return now }
	c := testApprovalCall(`{"b":2,"a":1}`)
	v := Verdict{Action: Ask, Rules: []string{"trifecta"}, Reason: "trifecta"}

	id, err := a.Ask("s-1", c, v)
	if err != nil || len(id) != 6 {
		t.Fatalf("Ask = (%q, %v)", id, err)
	}
	if info, err := os.Stat(filepath.Join(dir, id+".json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("record mode = %v, err = %v", info, err)
	}
	if ok, err := a.Take("s-1", c, v); err != nil || ok {
		t.Fatalf("Take unapproved = (%v, %v)", ok, err)
	}
	req, err := approveID(a, id)
	if err != nil || !req.Approved.Equal(now) {
		t.Fatalf("Approve = (%+v, %v)", req, err)
	}
	now = now.Add(5 * time.Minute)
	if id2, err := a.Ask("s-1", c, v); err != nil || id2 != id {
		t.Fatalf("Ask repeat = (%q, %v), want %q", id2, err, id)
	}
	if got, err := a.Get(id); err != nil || !got.Created.Equal(now) || !got.Approved.Equal(req.Approved) {
		t.Fatalf("Get after refresh = (%+v, %v)", got, err)
	}

	// Not valid for another session, other args, or other rules.
	if ok, _ := a.Take("s-2", c, v); ok {
		t.Error("Take accepted wrong session")
	}
	if ok, _ := a.Take("s-1", testApprovalCall(`{"a":1,"b":3}`), v); ok {
		t.Error("Take accepted wrong args")
	}
	if ok, _ := a.Take("s-1", c, Verdict{Rules: []string{"egress-host"}}); ok {
		t.Error("Take accepted wrong rules")
	}
	// Canonical equivalent JSON args match and consume once.
	if ok, err := a.Take("s-1", testApprovalCall(`{"a":1,"b":2}`), v); err != nil || !ok {
		t.Fatalf("Take valid = (%v, %v)", ok, err)
	}
	if ok, err := a.Take("s-1", c, v); err != nil || ok {
		t.Fatalf("Take second time = (%v, %v)", ok, err)
	}
}

func TestApprovalsCollisionExpiryCapAndDamaged(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	a, _ := NewApprovals(dir)
	a.now = func() time.Time { return now }

	c := testApprovalCall(`{"x":1}`)
	v := Verdict{Action: Deny, Rules: []string{"egress-host"}, Reason: "host"}
	h := callHash("s-1", c, v.Rules)

	// Force 6-char and 8-char prefix collisions with different full hashes.
	alt := func(prefix string) string {
		flip := "0"
		if h[len(prefix)] == '0' {
			flip = "1"
		}
		return prefix + flip + strings.Repeat("a", 64-len(prefix)-1)
	}
	writeCraftedRecord(t, dir, Request{ID: h[:6], Hash: alt(h[:6]), Created: now})
	writeCraftedRecord(t, dir, Request{ID: h[:8], Hash: alt(h[:8]), Created: now})
	id, err := a.Ask("s-1", c, v)
	if err != nil || id != h[:10] {
		t.Fatalf("colliding Ask = (%q, %v), want %q", id, err, h[:10])
	}
	// Future approval and expired (>10m) approval do not count.
	now = now.Add(time.Minute)
	if _, err := approveID(a, id); err != nil {
		t.Fatal(err)
	}
	now = now.Add(-time.Minute)
	if ok, err := a.Take("s-1", c, v); err != nil || ok {
		t.Errorf("Take future approval = (%v, %v)", ok, err)
	}
	now = now.Add(12 * time.Minute)
	if ok, err := a.Take("s-1", c, v); err != nil || ok {
		t.Errorf("Take expired approval = (%v, %v)", ok, err)
	}
	// Request older than 1 hour fails Get and Approve.
	now = now.Add(time.Hour)
	if _, err := a.Get(id); err == nil {
		t.Error("Get expired succeeded")
	}
	if _, err := approveID(a, id); err == nil {
		t.Error("Approve expired succeeded")
	}
	// Invalid IDs fail before touching disk.
	for _, bad := range []string{"", "short", "../etc/passwd", "ABCDEF", strings.Repeat("a", 65)} {
		if _, err := a.Get(bad); err == nil {
			t.Errorf("Get(%q) succeeded", bad)
		}
		if _, err := approveID(a, bad); err == nil {
			t.Errorf("Approve(%q) succeeded", bad)
		}
	}

	// Damaged, oversize, and mismatched-prefix records fail for their IDs
	// without breaking valid calls.
	os.WriteFile(filepath.Join(dir, "aaaaaa.json"), []byte("{bad"), 0o600)
	os.WriteFile(filepath.Join(dir, "bbbbbb.json"), bytes.Repeat([]byte(" "), maxApprovalBytes+10), 0o600)
	writeCraftedRecord(t, dir, Request{ID: "cccccc", Hash: strings.Repeat("d", 64), Created: now, Approved: now})
	for _, badID := range []string{"aaaaaa", "bbbbbb", "cccccc"} {
		if _, err := a.Get(badID); err == nil {
			t.Errorf("Get(%s) succeeded on damaged file", badID)
		}
	}
	// Long Server/Tool trimmed to 200 bytes cleanly.
	longCall := Call{Server: strings.Repeat("a", 199) + "€z", Tool: mcp.Tool{Name: strings.Repeat("🔥", 60)}}
	longID, err := a.Ask("s-1", longCall, v)
	if err != nil {
		t.Fatalf("Ask with damaged peers failed: %v", err)
	}
	longReq, err := a.Get(longID)
	if err != nil || len(longReq.Server) > 200 || !utf8.ValidString(longReq.Server) || len(longReq.Tool) > 200 || !utf8.ValidString(longReq.Tool) {
		t.Fatalf("trimmed request = %+v, %v", longReq, err)
	}
}

func TestApprovalsFullKeepsWaitingCalls(t *testing.T) {
	a, err := NewApprovals(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return now }
	v := Verdict{Action: Ask, Rules: []string{"trifecta"}}
	first, err := a.Ask("s-1", testApprovalCall(`{"i":0}`), v)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < maxApprovalRecords; i++ {
		c := testApprovalCall(fmt.Sprintf(`{"i":%d}`, i))
		writeCraftedRecord(t, a.dir, Request{ID: callHash("s-1", c, v.Rules)[:12], Hash: callHash("s-1", c, v.Rules), Created: now})
	}
	if id, err := a.Ask("s-1", testApprovalCall(`{"new":1}`), v); err == nil {
		t.Errorf("Ask on a full store gave id %q", id)
	}
	if id, err := a.Ask("s-1", testApprovalCall(`{"i":0}`), v); err != nil || id != first {
		t.Errorf("waiting call lost its id: %q, %v", id, err)
	}
	now = now.Add(2 * time.Hour)
	if _, err := a.Ask("s-1", testApprovalCall(`{"new":1}`), v); err != nil {
		t.Errorf("old records still block: %v", err)
	}
}

func TestApproveRefusesAnotherCall(t *testing.T) {
	a, err := NewApprovals(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c, v := testApprovalCall(`{"x":1}`), Verdict{Action: Ask, Rules: []string{"trifecta"}}
	id, err := a.Ask("s-1", c, v)
	if err != nil {
		t.Fatal(err)
	}
	shown, err := a.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	// The record changes while the user reads the question.
	other := shown
	other.Hash = id + strings.Repeat("0", 64-len(id))
	writeCraftedRecord(t, a.dir, other)
	if err := a.Approve(shown); err == nil {
		t.Error("approved a call the user was not shown")
	}
}

func TestApprovalsConcurrentGoroutinesAndProcesses(t *testing.T) {
	const workers = 20
	v, c := Verdict{Action: Ask, Rules: []string{"trifecta"}}, testApprovalCall(`{"k":"once"}`)

	t.Run("20 goroutines", func(t *testing.T) {
		dir := t.TempDir()
		a, _ := NewApprovals(dir)
		id, err := a.Ask("s-g", c, v)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := approveID(a, id); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		wins, errs := make(chan bool, workers), make(chan error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				store, _ := NewApprovals(dir)
				<-start
				ok, err := store.Take("s-g", c, v)
				errs <- err
				wins <- ok
			}()
		}
		close(start)
		wg.Wait()
		close(wins)
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("Take error: %v", err)
			}
		}
		got := 0
		for ok := range wins {
			if ok {
				got++
			}
		}
		if got != 1 {
			t.Fatalf("goroutine Take wins = %d, want 1", got)
		}
	})

	t.Run("20 processes", func(t *testing.T) {
		dir := t.TempDir()
		a, _ := NewApprovals(dir)
		id, err := a.Ask("s-p", c, v)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := approveID(a, id); err != nil {
			t.Fatal(err)
		}
		cmds, outs := make([]*exec.Cmd, workers), make([]bytes.Buffer, workers)
		for i := 0; i < workers; i++ {
			cmd := exec.Command(os.Args[0], "-test.run=^TestApprovalTakeSubprocessHelper$")
			cmd.Env = append(os.Environ(), "AFW_TEST_APPROVAL_HELPER=take", "AFW_TEST_APPROVAL_DIR="+dir)
			cmd.Stdout, cmd.Stderr = &outs[i], &outs[i]
			if err := cmd.Start(); err != nil {
				t.Fatalf("start %d: %v", i, err)
			}
			cmds[i] = cmd
		}
		wins := 0
		for i, cmd := range cmds {
			if err := cmd.Wait(); err != nil {
				t.Fatalf("worker %d: %v\n%s", i, err, outs[i].String())
			}
			if strings.Contains(outs[i].String(), "TAKEN=true") {
				wins++
			}
		}
		if wins != 1 {
			t.Fatalf("process Take wins = %d, want 1", wins)
		}
	})
}

func TestApprovalTakeSubprocessHelper(t *testing.T) {
	if os.Getenv("AFW_TEST_APPROVAL_HELPER") != "take" {
		return
	}
	a, err := NewApprovals(os.Getenv("AFW_TEST_APPROVAL_DIR"))
	if err != nil {
		t.Fatal(err)
	}
	ok, err := a.Take("s-p", testApprovalCall(`{"k":"once"}`), Verdict{Action: Ask, Rules: []string{"trifecta"}})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("TAKEN=%v\n", ok)
}

func approveID(a *Approvals, id string) (Request, error) {
	req, err := a.Get(id)
	if err != nil {
		return Request{}, err
	}
	if err := a.Approve(req); err != nil {
		return Request{}, err
	}
	return a.Get(id)
}
