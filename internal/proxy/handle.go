package proxy

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
)

// outcome is what happens to one message.
type outcome struct {
	send    *jsonrpc.Message // forwarded in place of the message; nil for none
	changed bool             // send differs from the message received
	reply   *jsonrpc.Message // goes back to the sender
}

// handle decides the fate of one message and does the bookkeeping.
func (p *proxy) handle(ctx context.Context, d *dir, m *jsonrpc.Message, raw []byte) outcome {
	var req *Pending
	switch m.Kind() {
	case jsonrpc.Response:
		if !d.toClient && p.own.deliver(m) {
			return outcome{} // the client answered the proxy, not the server
		}
		req = d.answered.take(*m.ID)
		if req == nil && d.toClient && p.mode == Enforce {
			// Nothing asked for this, or it came too late: the checks
			// that read responses rely on knowing the request, so an
			// unmatched one is never passed on unchecked.
			p.log("frame.drop", "from server: response to no pending request")
			return outcome{}
		}
	case jsonrpc.Request:
		if !d.toClient {
			if p.mode == Enforce {
				if state, ok := extractAskState(m.Params); ok {
					return p.handleAskRetry(ctx, d, m, state)
				}
			}
			if m.Method == "initialize" {
				p.noteInitialize(m.Params)
			}
		}
		if d.toClient && p.mode == Enforce && hasOwnPrefix(*m.ID) {
			p.log("frame.drop", "from server: request id in the reserved afw- namespace")
			return outcome{reply: errorReply(m.ID, codeInvalidRequest, "afw: request id is reserved")}
		}
	case jsonrpc.Notification:
		if !d.toClient && m.Method == "notifications/cancelled" {
			if p.cancelHeld(m.Params) {
				return outcome{} // drop: the server never saw the held call
			}
			p.cancelPendingListen(m.Params)
		}
	}
	dec, panicked := p.inspect(ctx, d, m, req)
	if p.mode == Enforce && !panicked && dec.Kind == Ask {
		if !d.toClient && m.Kind() == jsonrpc.Request && isModernRequest(m.Params) {
			if reply := p.tryResultAsk(d, m, dec); reply != nil {
				return outcome{reply: reply}
			}
		} else if p.tryHold(ctx, d, m, raw, dec) {
			return outcome{}
		}
	}
	return p.finishOutcome(d, m, dec, panicked, false)
}

// finishOutcome applies dec to m and performs pending-request bookkeeping.
func (p *proxy) finishOutcome(d *dir, m *jsonrpc.Message, dec Decision, panicked, forceChanged bool) outcome {
	out := p.apply(m, dec, panicked)
	if forceChanged && out.send != nil {
		out.changed = true
	}
	if out.send != nil && out.send.Kind() == jsonrpc.Request && !d.record.add(out.send) {
		p.log("frame.drop", fmt.Sprintf("from %s: too many pending requests", d.from))
		if p.mode == Enforce {
			return outcome{reply: errorReply(out.send.ID, codeInternal, "afw: too many pending requests")}
		}
	}
	return out
}

func (p *proxy) cancelPendingListen(params json.RawMessage) {
	if id, ok := extractRequestID(params); ok {
		p.c2s.dropIfMethod(id, "subscriptions/listen")
	}
}

// inspect calls the inspector and recovers its panics, one message at a time.
func (p *proxy) inspect(ctx context.Context, d *dir, m *jsonrpc.Message, req *Pending) (dec Decision, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			// Only the type: a panic value can carry message content.
			panicked, dec = true, Decision{}
			act := "forwarded"
			if p.mode == Enforce {
				act = "blocked"
			}
			p.log("inspector.panic", fmt.Sprintf("from %s: %T, message %s", d.from, r, act))
		}
	}()
	return d.call(ctx, m, req), false
}

// apply turns a decision into an outcome, enforcing the mode.
func (p *proxy) apply(m *jsonrpc.Message, dec Decision, panicked bool) outcome {
	if panicked {
		if p.mode == Monitor {
			return outcome{send: m}
		}
		if m.Kind() == jsonrpc.Request {
			return outcome{reply: errorReply(m.ID, codeInternal, "afw: internal error, message blocked")}
		}
		return outcome{}
	}
	if p.mode == Monitor || dec.Kind == Forward {
		return outcome{send: m} // monitor mode never changes traffic
	}
	switch dec.Kind {
	case Drop:
		return outcome{}
	case Replace, Answer, Ask:
		if dec.Msg == nil || dec.Msg.Kind() == jsonrpc.Invalid {
			p.log("frame.drop", "inspector returned no valid message")
			return outcome{}
		}
		if dec.Kind == Replace {
			return outcome{send: dec.Msg, changed: true}
		}
		return outcome{reply: dec.Msg}
	}
	p.log("frame.drop", fmt.Sprintf("inspector returned unknown decision %d", dec.Kind))
	return outcome{}
}
