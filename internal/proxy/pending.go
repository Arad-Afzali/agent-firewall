package proxy

import (
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
)

const (
	pendingTTL    = 10 * time.Minute
	sweepInterval = time.Minute
	// maxPending caps each table, so a peer flooding requests it never
	// lets the other side answer cannot grow the proxy's memory without end.
	maxPending = 4096
)

// idKey is the table key of an id. It is canonical, not the raw bytes: a
// client matches ids by value, so "a" must find "a" and 1.0 must find 1,
// or a server could answer under a spelling the proxy does not recognise and
// skip inspection.
func idKey(id jsonrpc.ID) string {
	raw := []byte(id.Key())
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return "s" + s
	}
	if f, err := strconv.ParseFloat(string(raw), 64); err == nil {
		return "n" + strconv.FormatFloat(f, 'g', -1, 64)
	}
	return "r" + string(raw)
}

// stringID returns the decoded value of a string id.
func stringID(id jsonrpc.ID) (string, bool) {
	var s string
	if json.Unmarshal([]byte(id.Key()), &s) != nil {
		return "", false
	}
	return s, true
}

// ownPrefix starts every id the proxy uses for its own requests.
const ownPrefix = "afw-"

func hasOwnPrefix(id jsonrpc.ID) bool {
	s, ok := stringID(id)
	return ok && strings.HasPrefix(s, ownPrefix)
}

// pendingTable remembers forwarded requests until their response passes.
type pendingTable struct {
	mu        sync.Mutex
	m         map[string]*Pending
	now       func() time.Time
	ttl       time.Duration
	max       int
	lastSweep time.Time
}

func newPendingTable() *pendingTable {
	return &pendingTable{m: map[string]*Pending{}, now: time.Now, ttl: pendingTTL, max: maxPending}
}

// add records request m, which has an id. It reports false, recording
// nothing, when the table is full even after dropping expired entries.
func (t *pendingTable) add(m *jsonrpc.Message) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.sweep(now)
	k := idKey(*m.ID)
	if _, exists := t.m[k]; !exists && len(t.m) >= t.max {
		t.lastSweep = time.Time{}
		t.sweep(now)
		if len(t.m) >= t.max {
			return false
		}
	}
	t.m[k] = newPending(m, now)
	return true
}

// expires reports whether a pending entry ages out after pendingTTL.
// subscriptions/listen stays open until the server ends it or the client
// cancels it, so expiring it would drop its final response as unknown.
func (p *Pending) expires() bool {
	return p.Method != "subscriptions/listen"
}

// take removes and returns the entry for id, or nil if there is none or it
// has expired.
func (t *pendingTable) take(id jsonrpc.ID) *Pending {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := idKey(id)
	p := t.m[k]
	delete(t.m, k)
	if p == nil || (p.expires() && t.now().Sub(p.Time) > t.ttl) {
		return nil
	}
	return p
}

// dropIfMethod removes the entry for id when its method equals method.
func (t *pendingTable) dropIfMethod(id jsonrpc.ID, method string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := idKey(id)
	if p := t.m[k]; p != nil && p.Method == method {
		delete(t.m, k)
	}
}

func (t *pendingTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.m)
}

// sweep drops expired entries. It runs at most once per sweepInterval, so a
// flood of requests does not make every insert scan the table.
func (t *pendingTable) sweep(now time.Time) {
	if now.Sub(t.lastSweep) < sweepInterval {
		return
	}
	t.lastSweep = now
	for k, p := range t.m {
		if p.expires() && now.Sub(p.Time) > t.ttl {
			delete(t.m, k)
		}
	}
}
