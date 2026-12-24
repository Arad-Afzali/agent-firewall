package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
)

const (
	codeInvalidRequest = -32600
	codeInternal       = -32603
	codeInvalidParams  = -32602
)

// dir is one direction of the relay.
type dir struct {
	from     string // "client" or "server", for the log
	toClient bool   // true when the messages travel server to client
	dst      *jsonrpc.Writer
	back     *jsonrpc.Writer // the sender, for answers
	record   *pendingTable   // forwarded requests are noted here
	answered *pendingTable   // responses from this side resolve entries here
	call     func(context.Context, *jsonrpc.Message, *Pending) Decision
}

func (p *proxy) clientDir() *dir {
	return &dir{
		from: "client", dst: p.toServer, back: p.toClient, record: p.c2s, answered: p.s2c,
		call: func(ctx context.Context, m *jsonrpc.Message, _ *Pending) Decision {
			return p.insp.ClientToServer(ctx, m)
		},
	}
}

func (p *proxy) serverDir() *dir {
	return &dir{
		from: "server", toClient: true, dst: p.toClient, back: p.toServer, record: p.s2c, answered: p.c2s,
		call: func(ctx context.Context, m *jsonrpc.Message, req *Pending) Decision {
			return p.insp.ServerToClient(ctx, m, req)
		},
	}
}

// pumpClient relays the client's lines to the server until the client's
// stream ends or the server cannot be written to.
func (p *proxy) pumpClient(ctx context.Context, r io.Reader) error {
	return p.pump(ctx, p.clientDir(), r)
}

// pumpServer relays the server's lines to the client.
func (p *proxy) pumpServer(ctx context.Context, r io.Reader) error {
	return p.pump(ctx, p.serverDir(), r)
}

func (p *proxy) pump(ctx context.Context, d *dir, r io.Reader) error {
	rd := jsonrpc.NewReader(r, p.maxLine)
	for ctx.Err() == nil {
		line, msgs, err := rd.Next()
		var werr error
		switch {
		case err == nil:
			werr = p.process(ctx, d, line, msgs)
		case errors.Is(err, jsonrpc.ErrInvalid):
			werr = p.invalidLine(d, line)
		case errors.Is(err, jsonrpc.ErrLineTooLong):
			p.log("frame.drop", fmt.Sprintf("from %s: line over the limit", d.from))
		default:
			return nil // end of stream, or a read error on a closed pipe
		}
		if werr != nil {
			return fmt.Errorf("proxy: relay from %s: %w", d.from, werr)
		}
	}
	return nil
}

// invalidLine drops a line that is not valid JSON-RPC in enforce mode and
// forwards it in monitor mode. The raw line is never logged, only its hash.
func (p *proxy) invalidLine(d *dir, line []byte) error {
	if p.mode == Monitor {
		return d.dst.WriteLine(line)
	}
	p.log("frame.drop", fmt.Sprintf("from %s: invalid frame, len=%d, %s", d.from, len(line), audit.HashArgs(line)))
	return nil
}

// process runs every message of one line through the inspector and writes
// what survives.
func (p *proxy) process(ctx context.Context, d *dir, line []byte, msgs []*jsonrpc.Message) error {
	batch := isBatch(line)
	var raws []json.RawMessage
	if batch {
		raws = splitBatch(line, len(msgs))
	}
	outs := make([]outcome, len(msgs))
	for i, m := range msgs {
		var raw []byte
		if !batch {
			raw = line
		} else if raws != nil {
			raw = bytes.Clone(raws[i])
		}
		outs[i] = p.handle(ctx, d, m, raw)
	}
	if out := p.assemble(line, msgs, outs); out != nil {
		if err := d.dst.WriteLine(out); err != nil {
			return err
		}
	}
	for _, o := range outs {
		if o.reply == nil {
			continue
		}
		if err := p.send(d.back, o.reply); err != nil {
			return err
		}
	}
	return nil
}

// assemble returns the line to forward, or nil for none. A line whose
// messages all pass unchanged goes out as the bytes received (invariant 3).
func (p *proxy) assemble(line []byte, msgs []*jsonrpc.Message, outs []outcome) []byte {
	if !isBatch(line) {
		o := outs[0]
		switch {
		case o.send == nil:
			return nil
		case !o.changed:
			return line
		}
		return p.encode(o.send)
	}
	same := true
	for _, o := range outs {
		same = same && o.send != nil && !o.changed
	}
	if same {
		return line
	}
	raws := splitBatch(line, len(msgs))
	var parts []json.RawMessage
	for i, o := range outs {
		switch {
		case o.send == nil:
		case o.changed || raws == nil:
			if b := p.encode(o.send); b != nil { // nil would become a null element
				parts = append(parts, b)
			}
		default:
			parts = append(parts, raws[i])
		}
	}
	if len(parts) == 0 {
		return nil
	}
	b, err := json.Marshal(parts)
	if err != nil {
		fmt.Fprintf(p.stderr, "afw: encode batch: %v\n", err)
		return nil
	}
	return b
}

// encode marshals m. A message that cannot be encoded is a bug in an
// inspector; the result is nil, so the message is dropped, never guessed at.
func (p *proxy) encode(m *jsonrpc.Message) []byte {
	b, err := json.Marshal(m)
	if err != nil {
		fmt.Fprintf(p.stderr, "afw: encode message: %v\n", err)
		return nil
	}
	return b
}

func isBatch(line []byte) bool {
	for _, c := range line {
		switch c {
		case ' ', '\t', '\r':
			continue
		}
		return c == '['
	}
	return false
}

// splitBatch returns the raw bytes of each array element, or nil if they
// cannot be matched one to one with the decoded messages.
func splitBatch(line []byte, n int) []json.RawMessage {
	var raws []json.RawMessage
	if json.Unmarshal(line, &raws) != nil || len(raws) != n {
		return nil
	}
	return raws
}
