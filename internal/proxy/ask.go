package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
)

// maxHeld bounds concurrent calls waiting for user confirmation so a flood of
// calls cannot grow goroutines or pending dialogs without end.
const maxHeld = 16

type cancelCause int

const (
	causeNone cancelCause = iota
	causeClientCancel
	causeClosing
)

type heldCall struct {
	key    string
	cancel context.CancelFunc
	cause  cancelCause // guarded by proxy.heldMu
}

// noteInitialize records whether the client's last initialize request
// declared form elicitation support (empty object or an object with a "form"
// object). Clients that never send initialize stay unaskable.
func (p *proxy) noteInitialize(params json.RawMessage) {
	p.canAsk.Store(canElicitForm(params))
}

func canElicitForm(params json.RawMessage) bool {
	pObj, ok := decodeJSONObject(params)
	if !ok {
		return false
	}
	return capsCanElicitForm(pObj["capabilities"])
}

func capsCanElicitForm(raw json.RawMessage) bool {
	caps, ok := decodeJSONObject(raw)
	if !ok {
		return false
	}
	el, ok := decodeJSONObject(caps["elicitation"])
	if !ok {
		return false
	}
	if len(el) == 0 {
		return true
	}
	_, ok = decodeJSONObject(el["form"])
	return ok
}

func decodeJSONObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

// tryHold starts an asynchronous elicitation for an Ask decision. It reports
// false when the call cannot be held and the caller should answer with
// dec.Msg instead.
func (p *proxy) tryHold(ctx context.Context, d *dir, m *jsonrpc.Message, raw []byte, dec Decision) bool {
	if d.toClient || m.Kind() != jsonrpc.Request || !p.canAsk.Load() {
		return false
	}
	if dec.Question == nil || dec.Question.Resolve == nil {
		return false
	}

	key := idKey(*m.ID)
	p.heldMu.Lock()
	if p.closing {
		p.heldMu.Unlock()
		return true // closing: write nothing
	}
	if _, exists := p.held[key]; exists || len(p.held) >= maxHeld {
		p.heldMu.Unlock()
		return false
	}
	askCtx, cancel := context.WithTimeout(ctx, p.askTimeout)
	h := &heldCall{key: key, cancel: cancel}
	p.held[key] = h
	p.wg.Add(1)
	p.heldMu.Unlock()

	go p.runHeld(ctx, askCtx, d, m, raw, dec, h)
	return true
}

// extractRequestID reads params.requestId from a notifications/cancelled payload.
func extractRequestID(params json.RawMessage) (jsonrpc.ID, bool) {
	obj, ok := decodeJSONObject(params)
	if !ok {
		return jsonrpc.ID{}, false
	}
	rawID, ok := obj["requestId"]
	if !ok {
		return jsonrpc.ID{}, false
	}
	var id jsonrpc.ID
	if json.Unmarshal(rawID, &id) != nil {
		return jsonrpc.ID{}, false
	}
	return id, true
}

// cancelHeld removes a held call matching notifications/cancelled's requestId
// and stops waiting on it. It reports true when the notification targeted a
// held call and must be dropped instead of forwarded.
func (p *proxy) cancelHeld(params json.RawMessage) bool {
	id, ok := extractRequestID(params)
	if !ok {
		return false
	}
	key := idKey(id)

	p.heldMu.Lock()
	h, found := p.held[key]
	if !found {
		p.heldMu.Unlock()
		return false
	}
	delete(p.held, key)
	h.cause = causeClientCancel
	p.heldMu.Unlock()

	h.cancel()
	return true
}

// withdrawAll cancels every held call. When closing is true, no new calls
// may be held and waiting goroutines write no further messages.
func (p *proxy) withdrawAll(closing bool) {
	p.heldMu.Lock()
	if closing {
		p.closing = true
	}
	calls := make([]*heldCall, 0, len(p.held))
	for k, h := range p.held {
		h.cause = causeClosing
		calls = append(calls, h)
		delete(p.held, k)
	}
	p.heldMu.Unlock()

	for _, h := range calls {
		h.cancel()
	}

	expired, active := p.resultAsks.drainAll(closing)
	d := p.clientDir()
	p.resolveDropped(d, expired, NoAnswer)
	p.resolveDropped(d, active, Withdrawn)
}

func (p *proxy) isClosing() bool {
	select {
	case <-p.quit:
		return true
	default:
	}
	p.heldMu.Lock()
	c := p.closing
	p.heldMu.Unlock()
	return c
}

// finishHeld tries to take h out of the held table. Whoever takes the entry
// out first wins, so a call is never both answered and forwarded or forwarded
// after cancellation.
func (p *proxy) finishHeld(h *heldCall) (won bool, cause cancelCause) {
	p.heldMu.Lock()
	defer p.heldMu.Unlock()
	if p.held[h.key] == h {
		delete(p.held, h.key)
		if p.closing {
			return false, causeClosing
		}
		return true, causeNone
	}
	return false, h.cause
}

func (p *proxy) runHeld(runCtx, askCtx context.Context, d *dir, m *jsonrpc.Message, raw []byte, dec Decision, h *heldCall) {
	defer p.wg.Done()
	defer h.cancel()

	needDeny := false
	defer func() {
		if r := recover(); r != nil {
			// Only the type: a panic value can carry message content.
			own, _ := p.finishHeld(h)
			p.log("inspector.panic", fmt.Sprintf("from %s: %T, message blocked", d.from, r))
			if (own || needDeny) && !p.isClosing() {
				_ = p.send(p.toClient, errorReply(m.ID, codeInternal, "afw: internal error, message blocked"))
			}
		}
	}()

	params := map[string]any{
		"message": dec.Question.Text,
		"requestedSchema": map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
	}
	askID, reply, err := p.askClientID(askCtx, "elicitation/create", params)
	won, cause := p.finishHeld(h)
	if !won {
		if cause == causeClientCancel && err != nil && askID.Key() != "" && !p.isClosing() {
			p.sendCancelled(askID, "call cancelled by client")
		}
		_ = dec.Question.Resolve(Withdrawn)
		return
	}
	if errors.Is(err, errProxyClosed) || runCtx.Err() != nil || p.isClosing() {
		_ = dec.Question.Resolve(Withdrawn)
		return
	}

	needDeny = true
	var ans AskAnswer
	switch {
	case err != nil && errors.Is(err, context.DeadlineExceeded):
		if askID.Key() != "" {
			p.sendCancelled(askID, "timed out waiting for answer")
		}
		ans = NoAnswer
	case err != nil:
		ans = Failed
	default:
		ans = parseElicitationAnswer(reply)
	}

	if ans == Accepted {
		p.acceptHeld(runCtx, d, m, raw, dec)
		needDeny = false
		return
	}
	denial := dec.Question.Resolve(ans)
	needDeny = false
	p.sendDenial(denial, dec.Msg)
}

func (p *proxy) acceptHeld(ctx context.Context, d *dir, m *jsonrpc.Message, raw []byte, dec Decision) {
	denial, secondDec, panicked := p.resolveAndReinspect(ctx, d, m, dec.Question)
	if denial != nil {
		p.sendDenial(denial, dec.Msg)
		return
	}
	out := p.apply(m, secondDec, panicked)
	if p.isClosing() {
		return
	}
	if out.send != nil {
		if out.send.Kind() == jsonrpc.Request && !d.record.add(out.send) {
			p.log("frame.drop", fmt.Sprintf("from %s: too many pending requests", d.from))
			_ = p.send(d.back, errorReply(out.send.ID, codeInternal, "afw: too many pending requests"))
			return
		}
		if !out.changed && len(raw) > 0 {
			_ = d.dst.WriteLine(raw)
		} else if b := p.encode(out.send); b != nil {
			_ = d.dst.WriteLine(b)
		}
		return
	}
	if out.reply != nil {
		_ = p.send(d.back, out.reply)
	}
}

// resolveAndReinspect serializes approval recording and the second inspection
// so two equal calls accepted concurrently do not consume each other's
// one-time approval.
func (p *proxy) resolveAndReinspect(ctx context.Context, d *dir, m *jsonrpc.Message, q *Question) (*jsonrpc.Message, Decision, bool) {
	p.resolveMu.Lock()
	defer p.resolveMu.Unlock()
	if denial := q.Resolve(Accepted); denial != nil {
		return denial, Decision{}, false
	}
	dec, panicked := p.inspect(ctx, d, m, nil)
	if q.Revoke != nil && (panicked || dec.Kind != Forward && dec.Kind != Replace) {
		q.Revoke()
	}
	return nil, dec, panicked
}

func (p *proxy) sendDenial(denial, fallback *jsonrpc.Message) {
	if p.isClosing() {
		return
	}
	if denial == nil || denial.Kind() == jsonrpc.Invalid {
		denial = fallback
	}
	if denial == nil || denial.Kind() == jsonrpc.Invalid {
		p.log("frame.drop", "inspector returned no valid message")
		return
	}
	_ = p.send(p.toClient, denial)
}

func (p *proxy) sendCancelled(id jsonrpc.ID, reason string) {
	if p.isClosing() {
		return
	}
	params, err := json.Marshal(map[string]any{"requestId": &id, "reason": reason})
	if err != nil {
		return
	}
	_ = p.send(p.toClient, &jsonrpc.Message{
		JSONRPC: "2.0",
		Method:  "notifications/cancelled",
		Params:  params,
	})
}

// parseElicitationAnswer extracts the client's action from an elicitation/create
// response. Every doubt fails closed as Failed.
func parseElicitationAnswer(m *jsonrpc.Message) AskAnswer {
	if m == nil || m.Error != nil {
		return Failed
	}
	return parseElicitationResult(m.Result)
}

// parseElicitationResult strictly extracts an elicitation action from a JSON
// object holding {"action": "accept"|"decline"|"cancel"}.
func parseElicitationResult(raw json.RawMessage) AskAnswer {
	obj, ok := decodeJSONObject(raw)
	if !ok {
		return Failed
	}
	rawAction, ok := obj["action"]
	if !ok {
		return Failed
	}
	trimmed := bytes.TrimSpace(rawAction)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return Failed
	}
	var action string
	if json.Unmarshal(trimmed, &action) != nil {
		return Failed
	}
	switch action {
	case "accept":
		return Accepted
	case "decline":
		return Declined
	case "cancel":
		return Dismissed
	default:
		return Failed
	}
}
