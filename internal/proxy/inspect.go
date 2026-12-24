package proxy

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// Kind says what the proxy does with a message after the inspector has seen it.
type Kind int

const (
	// Forward sends the message on unchanged, as the exact bytes received.
	Forward Kind = iota
	// Replace sends Decision.Msg on in place of the message.
	Replace
	// Drop discards the message. The sender gets no reply.
	Drop
	// Answer sends Decision.Msg back to the side the message came from and
	// does not forward the message.
	Answer
	// Ask holds the request while asking the client via elicitation/create.
	// Decision.Msg is the fallback denial when the client cannot be asked.
	Ask
)

// AskAnswer is the outcome of asking the client about a held call.
// The zero value fails closed.
type AskAnswer int

const (
	// Failed means the client returned an error, unreadable result, or unknown action.
	Failed AskAnswer = iota
	// Accepted means the user explicitly accepted the call ("action":"accept").
	Accepted
	// Declined means the user explicitly declined the call ("action":"decline").
	Declined
	// Dismissed means the user dismissed or cancelled the dialog ("action":"cancel").
	Dismissed
	// NoAnswer means the question timed out with no answer.
	NoAnswer
	// Withdrawn means the client cancelled the held call or the proxy is closing.
	Withdrawn
)

// Question describes a user prompt for an Ask decision.
type Question struct {
	Text    string                           // shown to the user
	Resolve func(AskAnswer) *jsonrpc.Message // nil: approved, inspect the call again; else the denial to send
	// Revoke takes the approval back when the second inspection blocks the
	// call after all, so that no later call can use it. May be nil.
	Revoke func()
}

// Decision is an Inspector's verdict on one message. The zero value forwards.
type Decision struct {
	Kind     Kind
	Msg      *jsonrpc.Message // for Replace, Answer, and Ask fallback
	Question *Question        // for Ask
}

// ReplaceWith builds a Replace decision.
func ReplaceWith(m *jsonrpc.Message) Decision { return Decision{Kind: Replace, Msg: m} }

// AnswerWith builds an Answer decision.
func AnswerWith(m *jsonrpc.Message) Decision { return Decision{Kind: Answer, Msg: m} }

// AskWith builds an Ask decision with a fallback denial message and question.
func AskWith(fallback *jsonrpc.Message, q *Question) Decision {
	return Decision{Kind: Ask, Msg: fallback, Question: q}
}

// DropMessage builds a Drop decision.
func DropMessage() Decision { return Decision{Kind: Drop} }

// Pending describes a request the proxy forwarded and has not yet seen a
// response to.
type Pending struct {
	ID     jsonrpc.ID
	Method string
	Tool   string // params.name of a tools/call, else empty
	Time   time.Time
}

// Inspector looks at every message that crosses the proxy. Both methods can
// be called from two goroutines at once, so an implementation must be safe for
// concurrent use. A panic is recovered per message (see Mode).
//
// In Monitor mode the proxy ignores every decision except Forward, so an
// inspector only reports there; it never changes traffic.
type Inspector interface {
	// ClientToServer sees each message the client sent.
	ClientToServer(ctx context.Context, m *jsonrpc.Message) Decision
	// ServerToClient sees each message the server sent. For a response, req
	// is the client request it answers, or nil if the proxy does not know it.
	ServerToClient(ctx context.Context, m *jsonrpc.Message, req *Pending) Decision
}

type noopInspector struct{}

func (noopInspector) ClientToServer(context.Context, *jsonrpc.Message) Decision {
	return Decision{}
}

func (noopInspector) ServerToClient(context.Context, *jsonrpc.Message, *Pending) Decision {
	return Decision{}
}

// newPending describes request m as the proxy sends it on.
func newPending(m *jsonrpc.Message, now time.Time) *Pending {
	p := &Pending{ID: *m.ID, Method: m.Method, Time: now}
	if m.Method == "tools/call" {
		var cp mcp.CallToolParams
		if json.Unmarshal(m.Params, &cp) == nil {
			p.Tool = cp.Name
		}
	}
	return p
}
