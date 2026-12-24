package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
)

// errProxyClosed is returned by askClient when the proxy shuts down first.
var errProxyClosed = errors.New("proxy: closed before the client answered")

// ownRequests tracks requests the proxy sent to the client itself, such as an
// elicitation. Their ids are "afw-<n>", a namespace the server may not use.
type ownRequests struct {
	mu   sync.Mutex
	next int64
	m    map[string]chan *jsonrpc.Message
}

func newOwnRequests() *ownRequests {
	return &ownRequests{m: map[string]chan *jsonrpc.Message{}}
}

func (o *ownRequests) register() (jsonrpc.ID, chan *jsonrpc.Message) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.next++
	id := jsonrpc.NewStringID(ownPrefix + strconv.FormatInt(o.next, 10))
	ch := make(chan *jsonrpc.Message, 1)
	s, _ := stringID(id)
	o.m[s] = ch
	return id, ch
}

func (o *ownRequests) forget(id jsonrpc.ID) {
	s, _ := stringID(id)
	o.mu.Lock()
	delete(o.m, s)
	o.mu.Unlock()
}

// deliver hands response m to the waiting askClient and reports whether it
// belongs to a request the proxy has issued (afw-1 to afw-<last>). Late or
// duplicate answers to an issued id are consumed so they never reach the server.
func (o *ownRequests) deliver(m *jsonrpc.Message) bool {
	s, ok := stringID(*m.ID)
	if !ok {
		return false
	}
	n, isOwn := parseOwnID(s)
	o.mu.Lock()
	ch, found := o.m[s]
	delete(o.m, s)
	issued := isOwn && n <= o.next
	o.mu.Unlock()
	if found {
		ch <- m // buffered, one send per entry
	}
	return found || issued
}

// parseOwnID parses "afw-<n>" for positive integers with canonical decimal
// formatting (no leading zero or sign), matching what register issues.
func parseOwnID(s string) (int64, bool) {
	rest, ok := strings.CutPrefix(s, ownPrefix)
	if !ok || rest == "" || rest[0] < '1' || rest[0] > '9' {
		return 0, false
	}
	n, err := strconv.ParseInt(rest, 10, 64)
	if err != nil || n < 1 {
		return 0, false
	}
	return n, strconv.FormatInt(n, 10) == rest
}

// askClient sends a request of the proxy's own to the client and waits for
// the answer. The answer is consumed by the client-to-server pump and never
// reaches the server. Used by the ask flow (ARCHITECTURE §9).
func (p *proxy) askClient(ctx context.Context, method string, params any) (*jsonrpc.Message, error) {
	_, m, err := p.askClientID(ctx, method, params)
	return m, err
}

// askClientID behaves like askClient and also returns the issued request id
// once the request has been written to the client.
func (p *proxy) askClientID(ctx context.Context, method string, params any) (jsonrpc.ID, *jsonrpc.Message, error) {
	select {
	case <-ctx.Done():
		return jsonrpc.ID{}, nil, fmt.Errorf("proxy: ask %s: %w", method, ctx.Err())
	case <-p.quit:
		return jsonrpc.ID{}, nil, errProxyClosed
	default:
	}
	id, ch := p.own.register()
	defer p.own.forget(id)
	req := &jsonrpc.Message{JSONRPC: "2.0", ID: &id, Method: method}
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return jsonrpc.ID{}, nil, fmt.Errorf("proxy: ask %s: encode: %w", method, err)
		}
		req.Params = b
	}
	if err := p.send(p.toClient, req); err != nil {
		return jsonrpc.ID{}, nil, fmt.Errorf("proxy: ask %s: %w", method, err)
	}
	select {
	case m := <-ch:
		return id, m, nil
	case <-ctx.Done():
		return id, nil, fmt.Errorf("proxy: ask %s: %w", method, ctx.Err())
	case <-p.quit:
		return id, nil, errProxyClosed
	}
}
