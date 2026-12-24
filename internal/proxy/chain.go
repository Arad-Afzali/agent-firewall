package proxy

import (
	"context"

	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
)

// chain runs inspectors in order. Forward passes the message to the next one;
// Replace passes the replacement on, so a later inspector sees what the
// client will see; Drop, Answer and Ask end the chain.
type chain []Inspector

// Chain combines inspectors. With none it forwards everything.
func Chain(insps ...Inspector) Inspector { return chain(insps) }

func (c chain) ClientToServer(ctx context.Context, m *jsonrpc.Message) Decision {
	return c.run(m, func(i Inspector, m *jsonrpc.Message) Decision { return i.ClientToServer(ctx, m) })
}

func (c chain) ServerToClient(ctx context.Context, m *jsonrpc.Message, req *Pending) Decision {
	return c.run(m, func(i Inspector, m *jsonrpc.Message) Decision { return i.ServerToClient(ctx, m, req) })
}

func (c chain) run(m *jsonrpc.Message, call func(Inspector, *jsonrpc.Message) Decision) Decision {
	out := Decision{}
	for _, i := range c {
		d := call(i, m)
		switch d.Kind {
		case Forward:
		case Replace:
			if d.Msg == nil {
				return d // invalid; the proxy drops it
			}
			out, m = d, d.Msg
		default:
			return d
		}
	}
	return out
}
