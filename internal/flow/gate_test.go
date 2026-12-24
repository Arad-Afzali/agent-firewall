package flow

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
)

type stubStore struct {
	state State
	err   error
}

func (s stubStore) Load(context.Context) (State, error)               { return s.state, s.err }
func (s stubStore) Mark(context.Context, Label, Event) (State, error) { return s.state, s.err }

type auditLine struct {
	Session    string `json:"session"`
	Server     string `json:"server"`
	Event      string `json:"event"`
	Tool       string `json:"tool"`
	Rule       string `json:"rule"`
	ArgsSHA256 string `json:"args_sha256"`
	Detail     string `json:"detail"`
}

func readAuditLines(t *testing.T, path string) []auditLine {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []auditLine
	for _, raw := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if raw == "" {
			continue
		}
		var l auditLine
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			t.Fatalf("unmarshal audit %q: %v", raw, err)
		}
		out = append(out, l)
	}
	return out
}

func TestGateEnforceApproveAndAudit(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	logger, err := audit.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	approvals, err := NewApprovals(filepath.Join(dir, "allow"))
	if err != nil {
		t.Fatal(err)
	}
	t1 := time.Date(2026, 12, 22, 10, 1, 58, 0, time.UTC)
	t2 := time.Date(2026, 12, 22, 10, 2, 3, 0, time.UTC)
	state := State{
		Tainted:   true,
		Private:   true,
		TaintedBy: []Event{{Time: t1, Server: "github", Tool: "search_issues"}},
		PrivateBy: []Event{{Time: t2, Server: "fs", Tool: "read_file"}},
	}

	g := &Gate{
		Policy:    policy.Default(),
		Store:     stubStore{state: state},
		Approvals: approvals,
		Audit:     logger,
		Session:   "s-gate",
	}
	call := Call{
		Server: "github", Tool: mcp.Tool{Name: "create_issue"},
		Labels: []Label{SinkEgress}, Args: json.RawMessage(`{"title":"hi"}`),
	}

	res := g.Check(context.Background(), call)
	if res.Action != Ask || res.ID == "" || strings.Join(res.Rules, ",") != "trifecta" {
		t.Fatalf("first Check = %+v", res)
	}
	if !res.State.Tainted || !res.State.Private || len(res.State.TaintedBy) != 1 || len(res.State.PrivateBy) != 1 {
		t.Fatalf("first Check State = %+v", res.State)
	}

	if _, err := approveID(approvals, res.ID); err != nil {
		t.Fatal(err)
	}
	res2 := g.Check(context.Background(), call)
	if res2.Action != Allow || res2.ID != "" {
		t.Fatalf("approved Check = %+v", res2)
	}

	// One-time approval is consumed; third call asks again.
	res3 := g.Check(context.Background(), call)
	if res3.Action != Ask || res3.ID == "" {
		t.Fatalf("third Check = %+v", res3)
	}

	lines := readAuditLines(t, logPath)
	if len(lines) != 3 {
		t.Fatalf("got %d audit lines, want 3", len(lines))
	}
	if lines[0].Event != "call.ask" || lines[0].Rule != "trifecta" || lines[0].ArgsSHA256 != audit.HashArgs(call.Args) {
		t.Errorf("line[0] = %+v", lines[0])
	}
	wantDetail := "tainted by github.search_issues at 10:01:58; private by fs.read_file at 10:02:03"
	if lines[0].Detail != wantDetail {
		t.Errorf("line[0].Detail = %q, want %q", lines[0].Detail, wantDetail)
	}
	if lines[1].Event != "call.allow" || !strings.HasPrefix(lines[1].Detail, "approved by the user") {
		t.Errorf("line[1] = %+v", lines[1])
	}
}

func TestGateMonitorModeAndUnknownMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	logger, _ := audit.Open(logPath)
	defer logger.Close()
	allowDir := filepath.Join(dir, "allow")
	approvals, _ := NewApprovals(allowDir)

	p := policy.Default()
	p.Mode = policy.ModeMonitor

	// Monitor converts Ask, Deny, and session-state errors to Allow without writing approvals.
	g := &Gate{Policy: p, Store: stubStore{state: State{Tainted: true, Private: true}}, Approvals: approvals, Audit: logger, Session: "s-mon"}
	rAsk := g.Check(context.Background(), Call{Server: "web", Tool: mcp.Tool{Name: "post"}, Labels: []Label{SinkEgress}})
	if rAsk.Action != Allow || rAsk.ID != "" || len(rAsk.Rules) != 1 || rAsk.Rules[0] != "trifecta" || rAsk.Reason == "" {
		t.Fatalf("monitor ask = %+v", rAsk)
	}
	rDeny := g.Check(context.Background(), Call{Server: "web", Tool: mcp.Tool{Name: "post"}, Hidden: true})
	if rDeny.Action != Allow || rDeny.ID != "" || len(rDeny.Rules) != 1 || rDeny.Rules[0] != "hidden-tool" {
		t.Fatalf("monitor deny = %+v", rDeny)
	}
	g.Store = stubStore{err: errors.New("boom")}
	rErr := g.Check(context.Background(), Call{Server: "web", Tool: mcp.Tool{Name: "post"}})
	if rErr.Action != Allow || rErr.ID != "" || len(rErr.Rules) != 1 || rErr.Rules[0] != "session-state" {
		t.Fatalf("monitor session-state = %+v", rErr)
	}
	if _, err := os.Stat(allowDir); !os.IsNotExist(err) {
		t.Errorf("monitor mode created approvals dir")
	}

	lines := readAuditLines(t, logPath)
	if len(lines) != 3 ||
		!strings.HasPrefix(lines[0].Detail, "monitor: would ask") ||
		!strings.HasPrefix(lines[1].Detail, "monitor: would deny") ||
		!strings.HasPrefix(lines[2].Detail, "monitor: would deny") {
		t.Errorf("monitor audit lines = %+v", lines)
	}

	// Unknown mode fails closed as enforce.
	p2 := policy.Default()
	p2.Mode = policy.Mode("custom")
	g2 := &Gate{Policy: p2, Store: stubStore{}, Audit: audit.Discard, Session: "s-unk"}
	if r := g2.Check(context.Background(), Call{Server: "web", Tool: mcp.Tool{Name: "x"}, Hidden: true}); r.Action != Deny {
		t.Errorf("unknown mode allowed hidden tool: %+v", r)
	}
}

func TestGateFailureModes(t *testing.T) {
	ctx := context.Background()

	// Failing store -> Deny with session-state and no approval ID.
	approvals, _ := NewApprovals(t.TempDir())
	g := &Gate{Policy: policy.Default(), Store: stubStore{err: errors.New("disk")}, Approvals: approvals, Audit: audit.Discard, Session: "s-1"}
	res := g.Check(ctx, Call{Server: "s", Tool: mcp.Tool{Name: "t"}})
	if res.Action != Deny || res.ID != "" || strings.Join(res.Rules, ",") != "session-state" {
		t.Fatalf("failing store = %+v", res)
	}

	// Failing approvals folder -> verdict preserved, ID empty.
	badApprovalsPath := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(badApprovalsPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badApprovals, _ := NewApprovals(badApprovalsPath)
	g2 := &Gate{Policy: policy.Default(), Store: stubStore{}, Approvals: badApprovals, Audit: audit.Discard, Session: "s-1"}
	res2 := g2.Check(ctx, Call{Server: "s", Tool: mcp.Tool{Name: "t"}, Hidden: true})
	if res2.Action != Deny || res2.ID != "" || strings.Join(res2.Rules, ",") != "hidden-tool" {
		t.Fatalf("failing approvals = %+v", res2)
	}

	// Failing (closed) audit log must never change Deny to Allow.
	closedLog, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	_ = closedLog.Close()
	g3 := &Gate{Policy: policy.Default(), Store: stubStore{}, Approvals: approvals, Audit: closedLog, Session: "s-1"}
	res3 := g3.Check(ctx, Call{Server: "s", Tool: mcp.Tool{Name: "t"}, Hidden: true})
	if res3.Action != Deny || res3.ID == "" {
		t.Fatalf("failing audit = %+v", res3)
	}
}
