package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
)

const (
	metaProtocolVersion    = "io.modelcontextprotocol/protocolVersion"
	metaClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
	askStatePrefix         = "afw-ask-"
	askKey                 = "afw"
	resultAskTTL           = 10 * time.Minute
	maxResultAsks          = 32
	// A stored call stays in memory for up to resultAskTTL, so 32 of them must
	// stay small. The question shows only the first 600 characters anyway.
	maxResultAskParams = 1 << 20

	expiredAskText  = "Blocked by afw: This approval question is no longer open. Make the call again to request approval."
	mismatchAskText = "Blocked by afw: The retry does not match the call that was asked about."
)

type resultAskEntry struct {
	msg *jsonrpc.Message
	q   *Question
	at  time.Time
}

// resultAskTable stores modern-protocol calls waiting for the client to resend
// them with params.inputResponses and params.requestState. Resolve is never
// called while holding mu because it touches files on disk.
type resultAskTable struct {
	mu       sync.Mutex
	entries  map[string]*resultAskEntry
	closing  bool
	now      func() time.Time
	ttl      time.Duration
	max      int
	randRead func([]byte) (int, error)
}

func newResultAskTable() *resultAskTable {
	return &resultAskTable{
		entries:  map[string]*resultAskEntry{},
		now:      time.Now,
		ttl:      resultAskTTL,
		max:      maxResultAsks,
		randRead: rand.Read,
	}
}

func (t *resultAskTable) newState() (string, error) {
	var b [16]byte
	if _, err := t.randRead(b[:]); err != nil {
		return "", err
	}
	return askStatePrefix + hex.EncodeToString(b[:]), nil
}

func (t *resultAskTable) sweepLocked(now time.Time) []*Question {
	var expired []*Question
	for k, e := range t.entries {
		if now.Sub(e.at) > t.ttl {
			expired = append(expired, e.q)
			delete(t.entries, k)
		}
	}
	return expired
}

func (t *resultAskTable) add(state string, m *jsonrpc.Message, q *Question) (ok bool, expired []*Question) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	expired = t.sweepLocked(now)
	if t.closing || len(t.entries) >= t.max {
		return false, expired
	}
	if _, exists := t.entries[state]; exists {
		return false, expired
	}
	t.entries[state] = &resultAskEntry{msg: m, q: q, at: now}
	return true, expired
}

// take removes and returns the unexpired entry for state, plus any expired
// entries swept from the table (including state itself if it had expired).
func (t *resultAskTable) take(state string) (entry *resultAskEntry, expired []*Question) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	expired = t.sweepLocked(now)
	e := t.entries[state]
	if e != nil {
		delete(t.entries, state)
	}
	return e, expired
}

func (t *resultAskTable) drainAll(closing bool) (expired, active []*Question) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if closing {
		t.closing = true
	}
	now := t.now()
	for k, e := range t.entries {
		if now.Sub(e.at) > t.ttl {
			expired = append(expired, e.q)
		} else {
			active = append(active, e.q)
		}
		delete(t.entries, k)
	}
	return expired, active
}

func extractMeta(params json.RawMessage) (map[string]json.RawMessage, bool) {
	obj, ok := decodeJSONObject(params)
	if !ok {
		return nil, false
	}
	return decodeJSONObject(obj["_meta"])
}

func decodeNonEmptyString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(trimmed, &s) != nil || s == "" {
		return "", false
	}
	return s, true
}

// isModernRequest reports whether params._meta carries a non-empty string
// protocolVersion, which marks a client using the 2026-07-28 protocol where
// servers must not send requests.
func isModernRequest(params json.RawMessage) bool {
	meta, ok := extractMeta(params)
	if !ok {
		return false
	}
	_, ok = decodeNonEmptyString(meta[metaProtocolVersion])
	return ok
}

func requestCanElicitForm(params json.RawMessage) bool {
	meta, ok := extractMeta(params)
	if !ok {
		return false
	}
	return capsCanElicitForm(meta[metaClientCapabilities])
}

func canResultAskMethod(method string) bool {
	switch method {
	case "tools/call", "resources/read", "prompts/get":
		return true
	}
	return false
}

// extractAskState returns params.requestState when it is a string carrying the
// proxy's own prefix, meaning the request answers a proxy question.
func extractAskState(params json.RawMessage) (string, bool) {
	obj, ok := decodeJSONObject(params)
	if !ok {
		return "", false
	}
	s, ok := decodeNonEmptyString(obj["requestState"])
	if !ok || !strings.HasPrefix(s, askStatePrefix) {
		return "", false
	}
	return s, true
}

// tryResultAsk stores a modern request and returns the input_required reply,
// or nil when the caller should fall back to Decision.Msg.
func (p *proxy) tryResultAsk(d *dir, m *jsonrpc.Message, dec Decision) *jsonrpc.Message {
	if !canResultAskMethod(m.Method) || !requestCanElicitForm(m.Params) {
		return nil
	}
	if dec.Question == nil || dec.Question.Resolve == nil || len(m.Params) > maxResultAskParams {
		return nil
	}
	state, err := p.resultAsks.newState()
	if err != nil {
		return nil
	}
	reply := inputRequiredReply(m.ID, dec.Question.Text, state)
	if reply == nil {
		return nil
	}
	ok, expired := p.resultAsks.add(state, m, dec.Question)
	p.resolveDropped(d, expired, NoAnswer)
	if !ok {
		return nil
	}
	return reply
}

func inputRequiredReply(id *jsonrpc.ID, text, state string) *jsonrpc.Message {
	res, err := json.Marshal(map[string]any{
		"resultType": "input_required",
		"inputRequests": map[string]any{
			askKey: map[string]any{
				"method": "elicitation/create",
				"params": map[string]any{
					"mode":    "form",
					"message": text,
					"requestedSchema": map[string]any{
						"type":       "object",
						"properties": map[string]any{},
					},
				},
			},
		},
		"requestState": state,
	})
	if err != nil {
		return nil
	}
	return &jsonrpc.Message{JSONRPC: "2.0", ID: id, Result: res}
}

func (p *proxy) handleAskRetry(ctx context.Context, d *dir, m *jsonrpc.Message, state string) outcome {
	entry, expired := p.resultAsks.take(state)
	p.resolveDropped(d, expired, NoAnswer)
	if entry == nil {
		return outcome{reply: denyReply(m.ID, expiredAskText, m.Method == "tools/call")}
	}
	if m.Method != entry.msg.Method || !sameCallParams(entry.msg.Params, m.Params) {
		_, _ = p.safeResolve(d, entry.q, Failed)
		return outcome{reply: denyReply(m.ID, mismatchAskText, m.Method == "tools/call")}
	}
	ans := parseInputResponse(m.Params)
	if ans != Accepted {
		denial, panicked := p.safeResolve(d, entry.q, ans)
		if panicked {
			return outcome{reply: errorReply(m.ID, codeInternal, "afw: internal error, message blocked")}
		}
		if denial == nil || denial.Kind() == jsonrpc.Invalid {
			return outcome{reply: denyReply(m.ID, "Blocked by afw: Approval was not granted.", m.Method == "tools/call")}
		}
		cp := *denial
		cp.ID = m.ID
		return outcome{reply: &cp}
	}
	rebuiltParams, ok := rebuildAcceptedParams(entry.msg.Params, m.Params)
	if !ok {
		_, _ = p.safeResolve(d, entry.q, Failed)
		return outcome{reply: denyReply(m.ID, mismatchAskText, m.Method == "tools/call")}
	}
	rebuilt := &jsonrpc.Message{
		JSONRPC: entry.msg.JSONRPC,
		ID:      m.ID,
		Method:  entry.msg.Method,
		Params:  rebuiltParams,
	}
	denial, secondDec, panicked := p.safeResolveAndReinspect(ctx, d, rebuilt, entry.q)
	if denial != nil {
		if denial.Kind() == jsonrpc.Invalid {
			p.log("frame.drop", "inspector returned no valid message")
			return outcome{}
		}
		cp := *denial
		cp.ID = m.ID
		return outcome{reply: &cp}
	}
	return p.finishOutcome(d, rebuilt, secondDec, panicked, true)
}

func (p *proxy) resolveDropped(d *dir, qs []*Question, ans AskAnswer) {
	for _, q := range qs {
		if q != nil && q.Resolve != nil {
			_, _ = p.safeResolve(d, q, ans)
		}
	}
}

func (p *proxy) safeResolve(d *dir, q *Question, ans AskAnswer) (denial *jsonrpc.Message, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			p.log("inspector.panic", fmt.Sprintf("from %s: %T, message blocked", d.from, r))
			denial, panicked = nil, true
		}
	}()
	return q.Resolve(ans), false
}

func (p *proxy) safeResolveAndReinspect(ctx context.Context, d *dir, m *jsonrpc.Message, q *Question) (denial *jsonrpc.Message, dec Decision, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			p.log("inspector.panic", fmt.Sprintf("from %s: %T, message blocked", d.from, r))
			denial, dec, panicked = nil, Decision{}, true
		}
	}()
	return p.resolveAndReinspect(ctx, d, m, q)
}

func parseInputResponse(params json.RawMessage) AskAnswer {
	obj, ok := decodeJSONObject(params)
	if !ok {
		return Failed
	}
	resps, ok := decodeJSONObject(obj["inputResponses"])
	if !ok {
		return Failed
	}
	raw, ok := resps[askKey]
	if !ok {
		return Failed
	}
	return parseElicitationResult(raw)
}

// sameCallParams compares two JSON-RPC params objects after removing top-level
// _meta, inputResponses and requestState, using canonical JSON with exact
// number preservation so whitespace or key order changes still match.
func sameCallParams(a, b json.RawMessage) bool {
	ca, ok := canonicalStrippedParams(a)
	if !ok {
		return false
	}
	cb, ok := canonicalStrippedParams(b)
	if !ok {
		return false
	}
	return bytes.Equal(ca, cb)
}

func canonicalStrippedParams(raw json.RawMessage) ([]byte, bool) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	obj, ok := v.(map[string]any)
	if !ok || obj == nil {
		return nil, false
	}
	delete(obj, "_meta")
	delete(obj, "inputResponses")
	delete(obj, "requestState")
	b, err := json.Marshal(obj)
	if err != nil {
		return nil, false
	}
	return b, true
}

// rebuildAcceptedParams starts from the first request's params (restoring any
// server-owned inputResponses and requestState while dropping afw's) and takes
// _meta from the retry so progress tokens and per-request metadata stay current.
func rebuildAcceptedParams(stored, retry json.RawMessage) (json.RawMessage, bool) {
	storedObj, ok := decodeJSONObject(stored)
	if !ok {
		return nil, false
	}
	retryObj, ok := decodeJSONObject(retry)
	if !ok {
		return nil, false
	}
	if meta, hasMeta := retryObj["_meta"]; hasMeta {
		storedObj["_meta"] = meta
	} else {
		delete(storedObj, "_meta")
	}
	b, err := json.Marshal(storedObj)
	if err != nil {
		return nil, false
	}
	return b, true
}
