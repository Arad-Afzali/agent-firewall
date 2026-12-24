package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
)

// maxCursorIDs bounds the memory of tools/list requests that carried a cursor.
const maxCursorIDs = 1024

// PinConfig configures a PinInspector.
type PinConfig struct {
	Server     string   // name used as the lock file key
	Session    string   // audit session id; empty uses the process id
	Command    []string // the server command, hashed into command_sha256
	LockPath   string
	OnUnpinned string // "pin" (default) or "hide"
	Mode       Mode
	Audit      *audit.Logger // nil discards
	Stderr     io.Writer     // warnings; nil discards
}

// PinInspector applies ARCHITECTURE §6 to tools/list results and blocks
// tools/call requests for tools it hid, so a client that cached an older list
// cannot reach a changed tool. It is safe for concurrent use.
//
// Pins are written in both modes: learning on first use is useful while
// watching. Monitor mode never changes traffic, it only logs and warns.
type PinInspector struct {
	cfg     PinConfig
	cmdHash string
	session string

	mu      sync.Mutex
	hidden  map[string]string   // tool name -> reason, as of its last listing
	visible map[string]struct{} // names listed and kept
	lockBad bool                // the lock was unreadable at the last listing
	cursors map[string]bool     // ids of tools/list requests that carried a cursor
}

// NewPinInspector checks cfg and returns the inspector.
func NewPinInspector(cfg PinConfig) (*PinInspector, error) {
	switch cfg.OnUnpinned {
	case "":
		cfg.OnUnpinned = "pin"
	case "pin", "hide":
	default:
		return nil, fmt.Errorf("proxy: on_unpinned must be pin or hide, got %q", cfg.OnUnpinned)
	}
	if cfg.LockPath == "" || len(cfg.Command) == 0 {
		return nil, errors.New("proxy: pin inspector needs a lock path and a command")
	}
	if cfg.Audit == nil {
		cfg.Audit = audit.Discard
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}
	return &PinInspector{
		cfg: cfg, cmdHash: pin.CommandHash(cfg.Command), session: defaultSession(cfg.Session),
		hidden: map[string]string{}, visible: map[string]struct{}{}, cursors: map[string]bool{},
	}, nil
}

// ClientToServer answers a tools/call for a hidden tool itself.
func (p *PinInspector) ClientToServer(_ context.Context, m *jsonrpc.Message) Decision {
	if m.Kind() != jsonrpc.Request {
		return Decision{}
	}
	switch m.Method {
	case "tools/list":
		p.noteListRequest(m)
	case "tools/call":
		var cp mcp.CallToolParams
		if json.Unmarshal(m.Params, &cp) != nil {
			// The tool cannot be known, so it cannot be checked: never
			// forward it unchecked in enforce mode.
			p.log("pin.blocked_call", "", "tools/call params could not be read")
			if p.cfg.Mode == Monitor {
				return Decision{}
			}
			return AnswerWith(errorReply(m.ID, codeInvalidParams, "afw: could not read tools/call params, blocked"))
		}
		reason, blocked := p.blockReason(cp.Name)
		if !blocked {
			return Decision{}
		}
		detail := blockDetail(reason)
		if p.cfg.Mode == Monitor {
			p.log("pin.blocked_call", cp.Name, detail+"; monitor mode, forwarded")
			return Decision{}
		}
		p.log("pin.blocked_call", cp.Name, detail)
		return AnswerWith(p.blockedReply(m.ID, cp.Name, reason))
	}
	return Decision{}
}

func (p *PinInspector) noteListRequest(m *jsonrpc.Message) {
	var params struct {
		Cursor string `json:"cursor"`
	}
	if len(m.Params) == 0 || json.Unmarshal(m.Params, &params) != nil || params.Cursor == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.cursors) >= maxCursorIDs {
		p.cursors = map[string]bool{}
	}
	p.cursors[m.ID.Key()] = true
}

// blockReason says whether a call to name must be refused. A tool not listed
// in this session (a client calling from a cached list) is allowed only if
// the lock pins it for this server under the same command: otherwise the
// user has never seen it, whatever on_unpinned says.
func (p *PinInspector) blockReason(name string) (string, bool) {
	p.mu.Lock()
	reason, hidden := p.hidden[name]
	bad := p.lockBad
	_, vis := p.visible[name]
	p.mu.Unlock()
	switch {
	case hidden:
		return reason, true
	case bad:
		return reasonLock, true
	case !vis:
		f, err := pin.Load(p.cfg.LockPath)
		if err != nil {
			return reasonLock, true
		}
		if e := f.Servers[p.cfg.Server]; e == nil || e.CommandSHA256 != p.cmdHash || e.Tools[name] == "" {
			return reasonUnlisted, true
		}
	}
	return "", false
}

func blockDetail(reason string) string {
	if reason == reasonUnlisted {
		return "call to a tool not listed in this session and not pinned"
	}
	return "call to a tool that is hidden (" + reason + ")"
}

var safeArg = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func shellArg(s string) string {
	s = pin.Sanitize(s, 80)
	if safeArg.MatchString(s) {
		return s
	}
	return strconv.Quote(s)
}

// blockedReply is the deny-style result of ARCHITECTURE §9: a normal result
// the model can read, not a protocol error.
func (p *PinInspector) blockedReply(id *jsonrpc.ID, tool, reason string) *jsonrpc.Message {
	t := strconv.Quote(pin.Sanitize(tool, 80))
	fix := "afw pin --name " + shellArg(p.cfg.Server)
	var text string
	switch reason {
	case reasonChanged:
		text = fmt.Sprintf("Blocked by afw (pin-changed): the tool %s changed since it was pinned, so afw hides it. Tell the user. After they have checked the change, they can run: %s", t, fix)
	case reasonUnpinned:
		text = fmt.Sprintf("Blocked by afw (pin-unpinned): the tool %s is not pinned yet and this setup hides unpinned tools. Tell the user. After they have checked it, they can run: %s", t, fix)
	case reasonUnlisted:
		text = fmt.Sprintf("Blocked by afw (pin-unlisted): the server did not list the tool %s in this session and it is not pinned, so afw blocked the call. Tell the user. If the server should offer this tool, they can run: %s", t, fix)
	case reasonDuplicate:
		text = fmt.Sprintf("Blocked by afw (pin-duplicate): the server lists the tool %s more than once, so afw hides every copy. Tell the user.", t)
	case reasonLock:
		text = fmt.Sprintf("Blocked by afw (pin-lock): afw cannot read its lock file, so it hides the tools of this server, including %s. Tell the user to fix or remove afw.lock.", t)
	default:
		text = fmt.Sprintf("Blocked by afw (pin-%s): afw could not verify the tool %s. Tell the user.", reason, t)
	}
	res, _ := json.Marshal(mcp.CallToolResult{IsError: true, Content: []mcp.Content{{Type: "text", Text: text}}})
	return &jsonrpc.Message{JSONRPC: "2.0", ID: id, Result: res}
}

// ServerToClient checks each successful tools/list result.
func (p *PinInspector) ServerToClient(_ context.Context, m *jsonrpc.Message, req *Pending) Decision {
	if req == nil || req.Method != "tools/list" || m.Kind() != jsonrpc.Response || m.Error != nil {
		return Decision{}
	}
	p.mu.Lock()
	paged := p.cursors[req.ID.Key()]
	delete(p.cursors, req.ID.Key())
	p.mu.Unlock()

	rest, raws, tools, err := splitToolList(m.Result)
	if err != nil {
		p.log("pin.parse_error", "", "the tools/list result could not be read: "+pin.Sanitize(err.Error(), 200))
		p.warn("could not read the tools/list result of %s", shellArg(p.cfg.Server))
		if p.cfg.Mode == Monitor {
			return Decision{}
		}
		return ReplaceWith(errorReply(m.ID, codeInternal, "afw: could not check the tool list, blocked"))
	}
	var next string
	_ = json.Unmarshal(rest["nextCursor"], &next) // absent or null: no more pages
	ev := p.judge(tools, paged || next != "")
	p.record(tools, ev)
	if p.cfg.Mode == Monitor || len(ev.hide) == 0 {
		return Decision{}
	}
	return filterList(m, rest, "tools", raws, func(i int) bool {
		_, h := ev.hide[i]
		return h
	})
}

// filterList rebuilds a list response without the entries for which hide(i)
// is true, preserving kept entries as raw bytes and every other result field
// unchanged.
func filterList(m *jsonrpc.Message, rest map[string]json.RawMessage, key string, raws []json.RawMessage, hide func(int) bool) Decision {
	kept := make([]json.RawMessage, 0, len(raws))
	for i, r := range raws {
		if !hide(i) {
			kept = append(kept, r)
		}
	}
	rest[key], _ = json.Marshal(kept)
	res, err := json.Marshal(rest)
	if err != nil {
		return ReplaceWith(errorReply(m.ID, codeInternal, "afw: could not rewrite the list"))
	}
	return ReplaceWith(&jsonrpc.Message{JSONRPC: m.JSONRPC, ID: m.ID, Result: res})
}

// splitList decodes a list result whose array is stored under key. rest holds
// every result field with the entries still raw, so kept entries go out as
// they came in.
func splitList(result json.RawMessage, key string) (rest map[string]json.RawMessage, raws []json.RawMessage, err error) {
	if err = json.Unmarshal(result, &rest); err != nil {
		return nil, nil, err
	}
	if rest == nil || rest[key] == nil {
		return nil, nil, fmt.Errorf("result has no %s array", key)
	}
	if err = json.Unmarshal(rest[key], &raws); err != nil {
		return nil, nil, err
	}
	return rest, raws, nil // null counts as an empty list: Go servers send it
}

// splitToolList decodes a tools/list result and parses each tool definition.
func splitToolList(result json.RawMessage) (rest map[string]json.RawMessage, raws []json.RawMessage, tools []mcp.Tool, err error) {
	rest, raws, err = splitList(result, "tools")
	if err != nil {
		return nil, nil, nil, err
	}
	tools = make([]mcp.Tool, len(raws))
	for i, r := range raws {
		if err = json.Unmarshal(r, &tools[i]); err != nil {
			return nil, nil, nil, err
		}
	}
	return rest, raws, tools, nil
}

// judge hashes the list and applies the §6 table, writing new pins. It
// returns the verdicts and the events to log.
func (p *PinInspector) judge(tools []mcp.Tool, paged bool) pinEval {
	listed := make([]listedTool, len(tools))
	count := map[string]int{}
	for _, t := range tools {
		count[t.Name]++
	}
	for i, t := range tools {
		h, err := pin.Hash(t)
		listed[i] = listedTool{name: t.Name, hash: h, err: err, dup: count[t.Name] > 1}
	}
	f, err := pin.Load(p.cfg.LockPath)
	if err != nil {
		return p.lockFailure(tools, err)
	}
	ev := evaluatePins(f, p.cfg.Server, p.cmdHash, p.cfg.OnUnpinned, listed, !paged)
	if !ev.write {
		return ev
	}
	var final pinEval
	err = pin.Update(p.cfg.LockPath, func(f *pin.File) error {
		// Another process may have written since the read above.
		final = evaluatePins(f, p.cfg.Server, p.cmdHash, p.cfg.OnUnpinned, listed, !paged)
		if !final.write {
			return pin.ErrNoChange
		}
		applyPins(f, p.cfg.Server, p.cmdHash, final, time.Now())
		return nil
	})
	switch {
	case err == nil:
		return final
	case errors.Is(err, pin.ErrCorrupt):
		return p.lockFailure(tools, err)
	}
	// Could not save: fail closed on what was about to be pinned.
	p.log("pin.lock_error", "", "high: could not write the lock file: "+pin.Sanitize(err.Error(), 300))
	p.warn("cannot write %s: %s", pin.Sanitize(p.cfg.LockPath, 200), pin.Sanitize(err.Error(), 200))
	for i, t := range listed {
		if _, ok := ev.add[t.name]; ok && !t.dup && t.err == nil {
			ev.hide[i] = reasonWrite
		}
	}
	ev.add = nil
	return ev
}

// lockFailure hides every tool: with an unreadable lock nothing can be vouched for.
func (p *PinInspector) lockFailure(tools []mcp.Tool, err error) pinEval {
	ev := pinEval{hide: map[int]string{}}
	for i := range tools {
		ev.hide[i] = reasonLock
	}
	ev.events = []pinEvent{{"pin.lock_error", "", "high: " + pin.Sanitize(err.Error(), 300)}}
	return ev
}

// record logs the events, warns, and updates the remembered state.
func (p *PinInspector) record(tools []mcp.Tool, ev pinEval) {
	verb, lockVerb := "is hidden", "hidden"
	if p.cfg.Mode == Monitor {
		verb, lockVerb = "would be hidden", "would be hidden"
	}
	warnUnpinned := func(tool string) {
		p.warn("tool %s of %s is not pinned yet and %s. Check it, then run: afw pin --name %s",
			strconv.Quote(pin.Sanitize(tool, 80)), strconv.Quote(pin.Sanitize(p.cfg.Server, 80)), verb, shellArg(p.cfg.Server))
	}
	lock := false
	for _, e := range ev.events {
		p.log(e.event, e.tool, e.detail)
		switch e.event {
		case "pin.changed":
			p.warn("tool %s of %s changed since it was pinned and %s. Check it, then run: afw pin --name %s",
				strconv.Quote(pin.Sanitize(e.tool, 80)), strconv.Quote(pin.Sanitize(p.cfg.Server, 80)), verb, shellArg(p.cfg.Server))
		case "pin.added":
			if p.cfg.OnUnpinned == "hide" {
				warnUnpinned(e.tool)
			}
		case "pin.new":
			for i, t := range tools {
				if ev.hide[i] == reasonUnpinned {
					warnUnpinned(t.Name)
				}
			}
		case "pin.lock_error":
			lock = true
			p.warn("lock file problem, tools of %s %s: %s", strconv.Quote(pin.Sanitize(p.cfg.Server, 80)), lockVerb, pin.Sanitize(e.detail, 200))
		case "pin.duplicate", "pin.command_changed":
			p.warn("%s for %s: %s", e.event, strconv.Quote(pin.Sanitize(p.cfg.Server, 80)), pin.Sanitize(e.tool+" "+e.detail, 200))
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lockBad = lock
	for i, t := range tools {
		if r, h := ev.hide[i]; h {
			p.hidden[t.Name] = r
			delete(p.visible, t.Name)
			continue
		}
		delete(p.hidden, t.Name)
		p.visible[t.Name] = struct{}{}
	}
}

func (p *PinInspector) log(event, tool, detail string) {
	err := p.cfg.Audit.Log(audit.Event{Session: p.session, Server: p.cfg.Server, Event: event, Tool: tool, Detail: detail})
	if err != nil {
		fmt.Fprintf(p.cfg.Stderr, "afw: audit: %v\n", err)
	}
}

func (p *PinInspector) warn(format string, args ...any) {
	fmt.Fprintf(p.cfg.Stderr, "afw: "+format+"\n", args...)
}
