package proxy

import (
	"fmt"
	"sort"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/pin"
)

// Why a tool is hidden or a call is blocked. They pick the wording of the
// blocked-call message.
const (
	reasonChanged   = "changed"   // hash differs from the pin
	reasonUnpinned  = "unpinned"  // not pinned and on_unpinned is hide
	reasonUnlisted  = "unlisted"  // never listed in this session and not pinned
	reasonDuplicate = "duplicate" // the name is listed twice
	reasonLock      = "lock"      // the lock file cannot be read
	reasonWrite     = "write"     // the pin could not be saved
	reasonHash      = "hash"      // the definition could not be hashed
)

// listedTool is one entry of a tools/list result, ready to be judged.
type listedTool struct {
	name string
	hash string
	err  error // hashing failed
	dup  bool  // the name appears more than once in the list
}

// pinEvent is one audit record the evaluation wants written.
type pinEvent struct{ event, tool, detail string }

// pinEval is the outcome of applying the ARCHITECTURE §6 table to one list.
type pinEval struct {
	hide   map[int]string    // index in the list -> reason
	events []pinEvent        // in the order they happened
	add    map[string]string // pins to write: name -> hash
	fresh  bool              // the server's entry is new or replaced
	write  bool              // the lock file must change
}

// evaluatePins applies the table to a list against the lock file content f.
// It is pure, so it can run again on the content re-read under the file lock.
func evaluatePins(f *pin.File, server, cmdHash, onUnpinned string, tools []listedTool, checkRemoved bool) pinEval {
	r := pinEval{hide: map[int]string{}, add: map[string]string{}}
	e := f.Servers[server]
	if e != nil && e.CommandSHA256 != cmdHash {
		r.events = append(r.events, pinEvent{"pin.command_changed", "",
			"high: the command differs from the pinned one, treated as a new server"})
		e = nil
	}
	r.fresh = e == nil
	pinning := onUnpinned == "pin"

	listed := make(map[string]bool, len(tools))
	dupSeen := map[string]bool{}
	newCount := 0
	for i, t := range tools {
		listed[t.name] = true
		switch {
		case t.dup:
			r.hide[i] = reasonDuplicate
			if !dupSeen[t.name] {
				dupSeen[t.name] = true
				r.events = append(r.events, pinEvent{"pin.duplicate", t.name,
					"high: the name is listed more than once, every copy is hidden"})
			}
		case t.err != nil:
			r.hide[i] = reasonHash
			r.events = append(r.events, pinEvent{"pin.hash_error", t.name, "the definition could not be hashed: " + t.err.Error()})
		case r.fresh:
			newCount++
			if pinning {
				r.add[t.name] = t.hash
			} else {
				r.hide[i] = reasonUnpinned
			}
		default:
			old, ok := e.Tools[t.name]
			switch {
			case !ok && pinning:
				r.add[t.name] = t.hash
				r.events = append(r.events, pinEvent{"pin.added", t.name, "not in the lock, pinned"})
			case !ok:
				r.hide[i] = reasonUnpinned
				r.events = append(r.events, pinEvent{"pin.added", t.name, "not in the lock, hidden until afw pin"})
			case old != t.hash:
				r.hide[i] = reasonChanged
				r.events = append(r.events, pinEvent{"pin.changed", t.name, "high: the definition differs from the pin, hidden"})
			}
		}
	}
	if r.fresh {
		verb := "pinned"
		if !pinning {
			verb = "hidden until afw pin"
		}
		r.events = append(r.events, pinEvent{"pin.new", "", fmt.Sprintf("server not in the lock: %d tools %s", newCount, verb)})
	}
	if e != nil && checkRemoved {
		var gone []string
		for name := range e.Tools {
			if !listed[name] {
				gone = append(gone, name)
			}
		}
		sort.Strings(gone)
		for _, name := range gone {
			r.events = append(r.events, pinEvent{"pin.removed", name, "pinned tool is no longer listed"})
		}
	}
	r.write = pinning && (r.fresh || len(r.add) > 0)
	return r
}

// applyPins writes the pins of r into f.
func applyPins(f *pin.File, server, cmdHash string, r pinEval, now time.Time) {
	if r.fresh || f.Servers[server] == nil {
		f.Servers[server] = &pin.Server{CommandSHA256: cmdHash, Tools: map[string]string{}}
	}
	e := f.Servers[server]
	for name, h := range r.add {
		e.Tools[name] = h
	}
	e.PinnedAt = now.UTC().Format(time.RFC3339)
}
