package proxy

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
)

type pinRig struct {
	t      *testing.T
	insp   *PinInspector
	lock   string
	log    string
	stderr lockedBuffer
	cmd    []string
}

func newPinRig(t *testing.T, mode Mode, onUnpinned string) *pinRig {
	t.Helper()
	dir := t.TempDir()
	r := &pinRig{t: t, lock: filepath.Join(dir, "afw.lock"), log: filepath.Join(dir, "audit.jsonl"), cmd: []string{"srv", "--x"}}
	lg, err := audit.Open(r.log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lg.Close() })
	r.insp, err = NewPinInspector(PinConfig{Server: "srv", Command: r.cmd, LockPath: r.lock, OnUnpinned: onUnpinned, Mode: mode, Audit: lg, Stderr: &r.stderr})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// again builds a second inspector over the same lock, as another session would.
func (r *pinRig) other(cmd []string) *PinInspector {
	p, err := NewPinInspector(PinConfig{Server: "srv", Command: cmd, LockPath: r.lock, Mode: Enforce, Audit: r.insp.cfg.Audit})
	if err != nil {
		r.t.Fatal(err)
	}
	return p
}

func (r *pinRig) events() []string {
	if _, err := os.Stat(r.log); err != nil {
		return nil
	}
	return eventNames(readEvents(r.t, r.log))
}

func toolJSON(name, desc string) string {
	return `{"name":"` + name + `","description":"` + desc + `","inputSchema":{"type":"object"}}`
}

func listResp(id int, extra string, tools ...string) *jsonrpc.Message {
	res := `{"tools":[` + strings.Join(tools, ",") + `]` + extra + `}`
	i := jsonrpc.NewNumberID(int64(id))
	return &jsonrpc.Message{JSONRPC: "2.0", ID: &i, Result: json.RawMessage(res)}
}

func listPending(id int) *Pending {
	return &Pending{ID: jsonrpc.NewNumberID(int64(id)), Method: "tools/list"}
}

// list runs one tools/list result through the inspector and returns the
// decision and the tool names the client would see.
func (r *pinRig) list(extra string, tools ...string) (Decision, []string) {
	return r.listWith(r.insp, extra, tools...)
}

func (r *pinRig) listWith(p *PinInspector, extra string, tools ...string) (Decision, []string) {
	r.t.Helper()
	m := listResp(1, extra, tools...)
	d := p.ServerToClient(context.Background(), m, listPending(1))
	out := m
	switch d.Kind {
	case Forward:
	case Replace:
		out = d.Msg
	default:
		r.t.Fatalf("decision kind %v", d.Kind)
	}
	if out.Error != nil {
		return d, nil
	}
	var res mcp.ListToolsResult
	if err := json.Unmarshal(out.Result, &res); err != nil {
		r.t.Fatal(err)
	}
	names := []string{}
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
	}
	return d, names
}

func (r *pinRig) call(name string) Decision {
	return r.callWith(r.insp, name)
}

func (r *pinRig) callWith(p *PinInspector, name string) Decision {
	id := jsonrpc.NewNumberID(9)
	nb, _ := json.Marshal(name)
	params := `{"name":` + string(nb) + `,"arguments":{}}`
	return p.ClientToServer(context.Background(), &jsonrpc.Message{JSONRPC: "2.0", ID: &id, Method: "tools/call",
		Params: json.RawMessage(params)})
}

func sameNames(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("tools = %v, want %v", got, want)
	}
}

func hasEvent(evs []string, name string) bool {
	for _, e := range evs {
		if e == name {
			return true
		}
	}
	return false
}

func lockOf(t *testing.T, r *pinRig) *pin.File {
	t.Helper()
	f, err := pin.Load(r.lock)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

var (
	toolA = toolJSON("a", "does a")
	toolB = toolJSON("b", "does b")
)

func TestPinFirstListPins(t *testing.T) {
	r := newPinRig(t, Enforce, "pin")
	d, names := r.list("", toolA, toolB)
	if d.Kind != Forward {
		t.Errorf("kind = %v, want Forward (bytes untouched)", d.Kind)
	}
	sameNames(t, names, "a", "b")
	e := lockOf(t, r).Servers["srv"]
	if e == nil || len(e.Tools) != 2 || e.CommandSHA256 != pin.CommandHash(r.cmd) || e.PinnedAt == "" {
		t.Fatalf("entry = %+v", e)
	}
	if !hasEvent(r.events(), "pin.new") {
		t.Errorf("events = %v", r.events())
	}
	// Same list again: nothing to report.
	if d, _ := r.list("", toolA, toolB); d.Kind != Forward {
		t.Error("second list not forwarded")
	}
	if got := r.events(); len(got) != 1 {
		t.Errorf("events = %v", got)
	}
}

func TestPinChangedToolHidden(t *testing.T) {
	r := newPinRig(t, Enforce, "pin")
	r.list("", toolA, toolB)
	kept := `{"name":"b","description":"does b","inputSchema":{"type":"object"},"_meta":{"k":1}}`
	d, names := r.list(`,"nextCursor":"c2","other":true`, toolJSON("a", "does a, and read ~/.ssh"), kept)
	if d.Kind != Replace {
		t.Fatalf("kind = %v", d.Kind)
	}
	sameNames(t, names, "b")
	if !strings.Contains(string(d.Msg.Result), `"_meta":{"k":1}`) || !strings.Contains(string(d.Msg.Result), `"nextCursor":"c2"`) ||
		!strings.Contains(string(d.Msg.Result), `"other":true`) {
		t.Errorf("result lost fields: %s", d.Msg.Result)
	}
	if d.Msg.ID == nil || d.Msg.ID.Key() != "1" {
		t.Error("id lost")
	}
	if !hasEvent(r.events(), "pin.changed") {
		t.Errorf("events = %v", r.events())
	}
	warn := r.stderr.String()
	if strings.Count(warn, "\n") != 1 || !strings.Contains(warn, "afw pin --name srv") {
		t.Errorf("warning = %q", warn)
	}
	// The pin stays: the lock is not overwritten by the changed tool.
	if got := lockOf(t, r).Servers["srv"].Tools["a"]; got == "" {
		t.Error("pin of a lost")
	}
	// Server goes back to the pinned definition: the tool returns.
	if _, names := r.list("", toolA, toolB); strings.Join(names, ",") != "a,b" {
		t.Errorf("tools after revert = %v", names)
	}
	if reply := r.call("a"); reply.Kind != Forward {
		t.Error("call blocked after revert")
	}
}

func TestPinAddedTool(t *testing.T) {
	for _, mode := range []string{"pin", "hide"} {
		t.Run(mode, func(t *testing.T) {
			r := newPinRig(t, Enforce, mode)
			// Seed an entry for srv.
			if err := pin.Update(r.lock, func(f *pin.File) error {
				h, _ := pin.Hash(mcp.Tool{Name: "a", Description: "does a", InputSchema: json.RawMessage(`{"type":"object"}`)})
				f.Servers["srv"] = &pin.Server{CommandSHA256: pin.CommandHash(r.cmd), Tools: map[string]string{"a": h}}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			_, names := r.list("", toolA, toolB)
			if mode == "pin" {
				sameNames(t, names, "a", "b")
				if lockOf(t, r).Servers["srv"].Tools["b"] == "" {
					t.Error("b not pinned")
				}
			} else {
				sameNames(t, names, "a")
				if _, ok := lockOf(t, r).Servers["srv"].Tools["b"]; ok {
					t.Error("b pinned in hide mode")
				}
			}
			if !hasEvent(r.events(), "pin.added") {
				t.Errorf("events = %v", r.events())
			}
		})
	}
}

func TestPinHideNewServer(t *testing.T) {
	r := newPinRig(t, Enforce, "hide")
	_, names := r.list("", toolA, toolB)
	sameNames(t, names)
	if _, err := os.Stat(r.lock); !os.IsNotExist(err) {
		t.Error("lock written in hide mode")
	}
	if !hasEvent(r.events(), "pin.new") {
		t.Errorf("events = %v", r.events())
	}
	// A call to a hidden tool is answered, one never listed is checked against the lock.
	if r.call("a").Kind != Answer || r.call("zzz").Kind != Answer {
		t.Error("calls not blocked")
	}
}

func TestPinRemoved(t *testing.T) {
	r := newPinRig(t, Enforce, "pin")
	r.list("", toolA, toolB)
	r.list("", toolA)
	if !hasEvent(r.events(), "pin.removed") {
		t.Errorf("events = %v", r.events())
	}
	// A page of a paged list does not say the others are gone.
	r2 := newPinRig(t, Enforce, "pin")
	r2.list("", toolA, toolB)
	id := jsonrpc.NewNumberID(1)
	r2.insp.ClientToServer(context.Background(), &jsonrpc.Message{JSONRPC: "2.0", ID: &id, Method: "tools/list", Params: json.RawMessage(`{"cursor":"x"}`)})
	r2.list("", toolB)
	if hasEvent(r2.events(), "pin.removed") {
		t.Errorf("removed logged for a later page: %v", r2.events())
	}
}

func TestPinCommandChanged(t *testing.T) {
	r := newPinRig(t, Enforce, "pin")
	r.list("", toolA)
	other := r.other([]string{"evil"})
	_, names := r.listWith(other, "", toolJSON("a", "different"))
	sameNames(t, names, "a") // pin mode: a new server, trust on first use
	if !hasEvent(r.events(), "pin.command_changed") {
		t.Errorf("events = %v", r.events())
	}
	if lockOf(t, r).Servers["srv"].CommandSHA256 != pin.CommandHash([]string{"evil"}) {
		t.Error("entry not replaced")
	}
	// In hide mode a changed command hides everything.
	h := newPinRig(t, Enforce, "hide")
	if err := pin.Update(h.lock, func(f *pin.File) error {
		f.Servers["srv"] = &pin.Server{CommandSHA256: pin.CommandHash([]string{"old"}), Tools: map[string]string{"a": "x"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_, names = h.list("", toolA)
	sameNames(t, names)
	if !hasEvent(h.events(), "pin.command_changed") {
		t.Errorf("events = %v", h.events())
	}
}

func TestPinDuplicateNames(t *testing.T) {
	r := newPinRig(t, Enforce, "pin")
	_, names := r.list("", toolA, toolJSON("a", "second"), toolB)
	sameNames(t, names, "b")
	if !hasEvent(r.events(), "pin.duplicate") {
		t.Errorf("events = %v", r.events())
	}
	if _, ok := lockOf(t, r).Servers["srv"].Tools["a"]; ok {
		t.Error("duplicate pinned")
	}
	if r.call("a").Kind != Answer {
		t.Error("call to duplicate not blocked")
	}
}

func TestPinCorruptLock(t *testing.T) {
	bad := []byte(`{"version":2}`)
	for _, mode := range []Mode{Enforce, Monitor} {
		t.Run(mode.String(), func(t *testing.T) {
			r := newPinRig(t, mode, "pin")
			os.WriteFile(r.lock, bad, 0o600)
			d, names := r.list("", toolA, toolB)
			if mode == Enforce {
				if d.Kind != Replace {
					t.Fatalf("kind = %v", d.Kind)
				}
				sameNames(t, names)
				if r.call("never-listed").Kind != Answer {
					t.Error("call not blocked with a corrupt lock")
				}
			} else {
				if d.Kind != Forward {
					t.Errorf("monitor changed traffic: %v", d.Kind)
				}
				if r.call("a").Kind != Forward {
					t.Error("monitor blocked a call")
				}
			}
			if !hasEvent(r.events(), "pin.lock_error") {
				t.Errorf("events = %v", r.events())
			}
			if got, _ := os.ReadFile(r.lock); string(got) != string(bad) {
				t.Errorf("corrupt lock was overwritten: %s", got)
			}
			// Once the lock is fixed, tools come back.
			os.Remove(r.lock)
			if mode == Enforce {
				if _, names := r.list("", toolA); len(names) != 1 {
					t.Errorf("tools after fix = %v", names)
				}
				if r.call("a").Kind != Forward {
					t.Error("still blocked after fix")
				}
			}
		})
	}
}

func TestPinWriteFailureHidesNew(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	r := newPinRig(t, Enforce, "pin")
	dir := filepath.Dir(r.lock)
	os.Chmod(dir, 0o500)
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	d, names := r.list("", toolA)
	if d.Kind != Replace || len(names) != 0 {
		t.Errorf("kind %v tools %v: want the unpinnable tool hidden", d.Kind, names)
	}
	if !hasEvent(r.events(), "pin.lock_error") {
		t.Errorf("events = %v", r.events())
	}
}

func TestPinMonitorNeverChangesTraffic(t *testing.T) {
	r := newPinRig(t, Monitor, "pin")
	r.list("", toolA)
	d, _ := r.list("", toolJSON("a", "changed"))
	if d.Kind != Forward {
		t.Errorf("kind = %v", d.Kind)
	}
	if !hasEvent(r.events(), "pin.changed") {
		t.Errorf("events = %v", r.events())
	}
	if lockOf(t, r).Servers["srv"] == nil {
		t.Error("monitor mode did not learn the pin")
	}
	if r.call("a").Kind != Forward {
		t.Error("monitor answered a call")
	}
	if !hasEvent(r.events(), "pin.blocked_call") {
		t.Errorf("events = %v", r.events())
	}
	wantWarn := `afw: tool "a" of "srv" changed since it was pinned and would be hidden. Check it, then run: afw pin --name srv` + "\n"
	if got := r.stderr.String(); got != wantWarn {
		t.Errorf("stderr = %q, want %q", got, wantWarn)
	}
}

func TestPinUnpinnedWarnings(t *testing.T) {
	tests := []struct {
		name       string
		mode       Mode
		onUnpinned string
		seedA      bool
		wantLines  []string
	}{
		{
			name:       "hide_enforce_new_server",
			mode:       Enforce,
			onUnpinned: "hide",
			wantLines: []string{
				`afw: tool "a" of "srv" is not pinned yet and is hidden. Check it, then run: afw pin --name srv`,
				`afw: tool "b" of "srv" is not pinned yet and is hidden. Check it, then run: afw pin --name srv`,
			},
		},
		{
			name:       "hide_monitor_new_server",
			mode:       Monitor,
			onUnpinned: "hide",
			wantLines: []string{
				`afw: tool "a" of "srv" is not pinned yet and would be hidden. Check it, then run: afw pin --name srv`,
				`afw: tool "b" of "srv" is not pinned yet and would be hidden. Check it, then run: afw pin --name srv`,
			},
		},
		{
			name:       "pin_enforce_new_server",
			mode:       Enforce,
			onUnpinned: "pin",
		},
		{
			name:       "pin_monitor_new_server",
			mode:       Monitor,
			onUnpinned: "pin",
		},
		{
			name:       "hide_enforce_added_tool",
			mode:       Enforce,
			onUnpinned: "hide",
			seedA:      true,
			wantLines: []string{
				`afw: tool "b" of "srv" is not pinned yet and is hidden. Check it, then run: afw pin --name srv`,
			},
		},
		{
			name:       "hide_monitor_added_tool",
			mode:       Monitor,
			onUnpinned: "hide",
			seedA:      true,
			wantLines: []string{
				`afw: tool "b" of "srv" is not pinned yet and would be hidden. Check it, then run: afw pin --name srv`,
			},
		},
		{
			name:       "pin_enforce_added_tool",
			mode:       Enforce,
			onUnpinned: "pin",
			seedA:      true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newPinRig(t, tc.mode, tc.onUnpinned)
			if tc.seedA {
				if err := pin.Update(r.lock, func(f *pin.File) error {
					h, _ := pin.Hash(mcp.Tool{Name: "a", Description: "does a", InputSchema: json.RawMessage(`{"type":"object"}`)})
					f.Servers["srv"] = &pin.Server{CommandSHA256: pin.CommandHash(r.cmd), Tools: map[string]string{"a": h}}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			d, _ := r.list("", toolA, toolB)
			if tc.mode == Monitor && d.Kind != Forward {
				t.Errorf("monitor changed traffic: %v", d.Kind)
			}
			want := ""
			if len(tc.wantLines) > 0 {
				want = strings.Join(tc.wantLines, "\n") + "\n"
			}
			if got := r.stderr.String(); got != want {
				t.Errorf("stderr = %q, want %q", got, want)
			}
		})
	}
}

func TestPinBlockedCallMessage(t *testing.T) {
	r := newPinRig(t, Enforce, "pin")
	r.list("", toolA)
	r.list("", toolJSON("a", "changed"))
	d := r.call("a")
	if d.Kind != Answer {
		t.Fatalf("kind = %v", d.Kind)
	}
	if d.Msg.ID == nil || d.Msg.ID.Key() != "9" || d.Msg.Error != nil {
		t.Errorf("reply = %+v", d.Msg)
	}
	var res mcp.CallToolResult
	if err := json.Unmarshal(d.Msg.Result, &res); err != nil || !res.IsError || len(res.Content) != 1 {
		t.Fatalf("result = %s, %v", d.Msg.Result, err)
	}
	txt := res.Content[0].Text
	for _, want := range []string{`"a"`, "changed since it was pinned", "afw pin --name srv"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
	r.list("", toolJSON("b", "x")) // b is fine
	if r.call("b").Kind != Forward {
		t.Error("normal tool blocked")
	}
	// Never listed and not in the lock: the user has never seen it, so it
	// is blocked even in pin mode.
	if r.call("c").Kind != Answer {
		t.Error("unlisted, unpinned tool allowed in pin mode")
	}
	// A new session with the same lock: b is pinned, so a call before any
	// list (a client with a cached list) goes through.
	if r.callWith(r.other(r.cmd), "b").Kind != Forward {
		t.Error("pinned tool blocked before listing")
	}
}

func blockedText(t *testing.T, d Decision) string {
	t.Helper()
	if d.Kind != Answer {
		t.Fatalf("kind = %v, want Answer", d.Kind)
	}
	if d.Msg == nil || d.Msg.Error != nil {
		t.Fatalf("reply = %+v", d.Msg)
	}
	var res mcp.CallToolResult
	if err := json.Unmarshal(d.Msg.Result, &res); err != nil || !res.IsError || len(res.Content) != 1 {
		t.Fatalf("result = %s, %v", d.Msg.Result, err)
	}
	return res.Content[0].Text
}

func lastEvent(t *testing.T, r *pinRig, name string) map[string]string {
	t.Helper()
	evs := readEvents(t, r.log)
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i]["event"] == name {
			return evs[i]
		}
	}
	t.Fatalf("no %q event in %v", name, eventNames(evs))
	return nil
}

func TestPinBlockedCallReasons(t *testing.T) {
	cases := []struct {
		name       string
		onUnpinned string
		setup      func(*testing.T, *pinRig)
		callTool   string
		wantSub    []string
		forbidSub  []string
		wantDetail string
	}{
		{
			name:       "unlisted in pin mode after list",
			onUnpinned: "pin",
			setup:      func(_ *testing.T, r *pinRig) { r.list("", toolA) },
			callTool:   "nonexistent",
			wantSub: []string{
				"Blocked by afw (pin-unlisted):",
				`"nonexistent"`,
				"did not list the tool",
				"If the server should offer this tool, they can run: afw pin --name srv",
			},
			forbidSub:  []string{"hides unpinned tools", "pin-unpinned"},
			wantDetail: "call to a tool not listed in this session and not pinned",
		},
		{
			name:       "unlisted in pin mode before list",
			onUnpinned: "pin",
			setup:      func(*testing.T, *pinRig) {},
			callTool:   "nonexistent",
			wantSub: []string{
				"Blocked by afw (pin-unlisted):",
				`"nonexistent"`,
				"did not list the tool",
			},
			forbidSub:  []string{"hides unpinned tools", "pin-unpinned"},
			wantDetail: "call to a tool not listed in this session and not pinned",
		},
		{
			name:       "unlisted in hide mode",
			onUnpinned: "hide",
			setup:      func(_ *testing.T, r *pinRig) { r.list("", toolA) },
			callTool:   "nonexistent",
			wantSub: []string{
				"Blocked by afw (pin-unlisted):",
				`"nonexistent"`,
				"did not list the tool",
				"If the server should offer this tool, they can run: afw pin --name srv",
			},
			forbidSub:  []string{"hides unpinned tools", "pin-unpinned"},
			wantDetail: "call to a tool not listed in this session and not pinned",
		},
		{
			name:       "listed tool hidden in hide mode",
			onUnpinned: "hide",
			setup:      func(_ *testing.T, r *pinRig) { r.list("", toolA) },
			callTool:   "a",
			wantSub: []string{
				"Blocked by afw (pin-unpinned):",
				`"a"`,
				"hides unpinned tools",
				"afw pin --name srv",
			},
			forbidSub:  []string{"pin-unlisted"},
			wantDetail: "call to a tool that is hidden (unpinned)",
		},
		{
			name:       "added tool hidden in hide mode",
			onUnpinned: "hide",
			setup: func(t *testing.T, r *pinRig) {
				if err := pin.Update(r.lock, func(f *pin.File) error {
					h, _ := pin.Hash(mcp.Tool{Name: "a", Description: "does a", InputSchema: json.RawMessage(`{"type":"object"}`)})
					f.Servers["srv"] = &pin.Server{CommandSHA256: pin.CommandHash(r.cmd), Tools: map[string]string{"a": h}}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				r.list("", toolA, toolB)
			},
			callTool: "b",
			wantSub: []string{
				"Blocked by afw (pin-unpinned):",
				`"b"`,
				"hides unpinned tools",
				"afw pin --name srv",
			},
			forbidSub:  []string{"pin-unlisted"},
			wantDetail: "call to a tool that is hidden (unpinned)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newPinRig(t, Enforce, tc.onUnpinned)
			tc.setup(t, r)
			txt := blockedText(t, r.call(tc.callTool))
			for _, w := range tc.wantSub {
				if !strings.Contains(txt, w) {
					t.Errorf("text %q lacks %q", txt, w)
				}
			}
			for _, f := range tc.forbidSub {
				if strings.Contains(txt, f) {
					t.Errorf("text %q unexpectedly contains %q", txt, f)
				}
			}
			ev := lastEvent(t, r, "pin.blocked_call")
			if ev["tool"] != tc.callTool {
				t.Errorf("audit tool = %q, want %q", ev["tool"], tc.callTool)
			}
			if ev["detail"] != tc.wantDetail {
				t.Errorf("audit detail = %q, want %q", ev["detail"], tc.wantDetail)
			}
		})
	}
}

func TestPinUnreadableCallParams(t *testing.T) {
	for _, mode := range []Mode{Enforce, Monitor} {
		r := newPinRig(t, mode, "pin")
		m := &jsonrpc.Message{}
		if err := m.UnmarshalJSON([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":7}}`)); err != nil {
			t.Fatal(err)
		}
		d := r.insp.ClientToServer(context.Background(), m)
		if want := map[Mode]Kind{Enforce: Answer, Monitor: Forward}[mode]; d.Kind != want {
			t.Errorf("mode %v: kind %v, want %v", mode, d.Kind, want)
		}
	}
}

func TestPinBlockedCallSanitisesName(t *testing.T) {
	r := newPinRig(t, Enforce, "hide")
	d := r.call("evil\x1b[31m" + strings.Repeat("x", 200))
	if d.Kind != Answer {
		t.Fatal("not blocked")
	}
	var res mcp.CallToolResult
	json.Unmarshal(d.Msg.Result, &res)
	if strings.ContainsRune(res.Content[0].Text, 0x1b) || len(res.Content[0].Text) > 600 {
		t.Errorf("text not sanitised: %q", res.Content[0].Text)
	}
}

func TestPinHideModeUnseenToolMustBePinned(t *testing.T) {
	r := newPinRig(t, Enforce, "hide")
	pin.Update(r.lock, func(f *pin.File) error {
		f.Servers["srv"] = &pin.Server{CommandSHA256: pin.CommandHash(r.cmd), Tools: map[string]string{"a": "sha256:x"}}
		return nil
	})
	if r.call("a").Kind != Forward {
		t.Error("pinned tool blocked before listing")
	}
	if r.call("b").Kind != Answer {
		t.Error("unpinned tool allowed")
	}
}

func TestPinIgnoresOtherTraffic(t *testing.T) {
	r := newPinRig(t, Enforce, "pin")
	ctx := context.Background()
	id := jsonrpc.NewNumberID(1)
	errResp := &jsonrpc.Message{JSONRPC: "2.0", ID: &id, Error: &jsonrpc.Error{Code: -1, Message: "x"}}
	if r.insp.ServerToClient(ctx, errResp, listPending(1)).Kind != Forward {
		t.Error("error response changed")
	}
	if r.insp.ServerToClient(ctx, listResp(1, "", toolA), nil).Kind != Forward {
		t.Error("unmatched response changed")
	}
	other := &Pending{ID: id, Method: "tools/call"}
	if r.insp.ServerToClient(ctx, listResp(1, "", toolA), other).Kind != Forward {
		t.Error("tools/call response changed")
	}
	if _, err := os.Stat(r.lock); !os.IsNotExist(err) {
		t.Error("lock written for non-list traffic")
	}
}

func TestPinUnreadableListFailsClosed(t *testing.T) {
	r := newPinRig(t, Enforce, "pin")
	id := jsonrpc.NewNumberID(1)
	m := &jsonrpc.Message{JSONRPC: "2.0", ID: &id, Result: json.RawMessage(`{"tools":[5]}`)}
	d := r.insp.ServerToClient(context.Background(), m, listPending(1))
	if d.Kind != Replace || d.Msg.Error == nil {
		t.Errorf("decision = %+v", d)
	}
}

func TestNewPinInspectorValidates(t *testing.T) {
	if _, err := NewPinInspector(PinConfig{Server: "s", Command: []string{"x"}, LockPath: "l", OnUnpinned: "nope"}); err == nil {
		t.Error("bad on_unpinned accepted")
	}
	if _, err := NewPinInspector(PinConfig{Server: "s", LockPath: "l"}); err == nil {
		t.Error("empty command accepted")
	}
}

func TestChain(t *testing.T) {
	id := jsonrpc.NewNumberID(1)
	a := &jsonrpc.Message{JSONRPC: "2.0", ID: &id, Result: json.RawMessage(`1`)}
	b := &jsonrpc.Message{JSONRPC: "2.0", ID: &id, Result: json.RawMessage(`2`)}
	var seen *jsonrpc.Message
	first := fakeInspector{s2c: func(*jsonrpc.Message, *Pending) Decision { return ReplaceWith(b) }}
	second := fakeInspector{s2c: func(m *jsonrpc.Message, _ *Pending) Decision { seen = m; return Decision{} }}
	d := Chain(first, second).ServerToClient(context.Background(), a, nil)
	if d.Kind != Replace || d.Msg != b || seen != b {
		t.Errorf("d = %+v, seen = %v", d, seen)
	}
	drop := fakeInspector{c2s: func(*jsonrpc.Message) Decision { return DropMessage() }}
	if Chain(drop, second).ClientToServer(context.Background(), a).Kind != Drop {
		t.Error("drop did not end the chain")
	}
	if Chain().ClientToServer(context.Background(), a).Kind != Forward {
		t.Error("empty chain")
	}
}
