package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
)

const (
	// ProtocolVersion is the MCP revision the client announces.
	ProtocolVersion = "2025-06-18"

	clientName    = "afw"
	clientVersion = "0.1.0"

	// maxPages bounds cursor following, so a server cannot keep a scan busy
	// forever by always returning another cursor.
	maxPages = 1000

	defaultCallTimeout = 30 * time.Second
	methodNotFound     = -32601
)

// closeGrace is how long Close waits for the server to exit after its stdin
// is closed. A variable so tests can shorten it.
var closeGrace = 5 * time.Second

// ErrClosed is returned by calls made after Close.
var ErrClosed = errors.New("mcp: client closed")

// RPCError is a JSON-RPC error response from the server.
type RPCError struct {
	Code    int
	Message string
}

// Error implements error.
func (e *RPCError) Error() string {
	return fmt.Sprintf("mcp: server error %d: %s", e.Code, e.Message)
}

// NotificationHandler receives server notifications. It runs on the client's
// reader goroutine, so it must return quickly and must not call the Client.
type NotificationHandler func(method string, params json.RawMessage)

// Option configures a Client.
type Option func(*Client)

// WithStderr sends the server process's stderr to w. The default discards it.
// Only Start uses it.
func WithStderr(w io.Writer) Option { return func(c *Client) { c.stderr = w } }

// WithNotificationHandler sets the handler for server notifications, such as
// notifications/tools/list_changed.
func WithNotificationHandler(h NotificationHandler) Option {
	return func(c *Client) { c.onNotify = h }
}

// WithCallTimeout sets the longest any one call may take; a shorter deadline
// on the caller's context still wins. Default 30 s.
func WithCallTimeout(d time.Duration) Option { return func(c *Client) { c.timeout = d } }

type reply struct {
	msg *jsonrpc.Message
	err error
}

// Client is an MCP client talking to one server over newline-delimited
// JSON-RPC. It is safe for concurrent use.
type Client struct {
	w        *jsonrpc.Writer
	stdin    io.Closer
	stderr   io.Writer
	onNotify NotificationHandler
	timeout  time.Duration

	nextID atomic.Int64

	mu      sync.Mutex
	pending map[string]chan reply
	dead    error // set once the reader has stopped; later calls fail with it
	closed  bool

	cmd      *exec.Cmd // nil for NewClient
	kill     func()    // unblocks the reader when the server will not exit
	done     chan struct{}
	waitErr  error // process exit status, valid after done is closed
	closeOne sync.Once
}

// Start runs cmd (cmd[0] is the program) with stdin and stdout piped to the
// client. env nil inherits the current environment. The process is killed if
// ctx is cancelled, so ctx must outlive the client's use.
func Start(ctx context.Context, cmd []string, env []string, opts ...Option) (*Client, error) {
	if len(cmd) == 0 {
		return nil, errors.New("mcp: start: empty command")
	}
	c := newClient(opts)
	p := exec.CommandContext(ctx, cmd[0], cmd[1:]...)
	if env != nil {
		p.Env = env
	}
	if c.stderr != nil {
		p.Stderr = c.stderr
	} // else nil: os/exec connects it to the null device
	in, err := p.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("mcp: start %s: %w", cmd[0], err)
	}
	out, err := p.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("mcp: start %s: %w", cmd[0], err)
	}
	if err := p.Start(); err != nil {
		return nil, fmt.Errorf("mcp: start %s: %w", cmd[0], err)
	}
	c.cmd = p
	c.stdin = in
	c.w = jsonrpc.NewWriter(in)
	// Killing the process is not enough: a launcher such as npx starts the
	// real server as its own child, which keeps stdout open after the
	// launcher dies, and the reader would never see EOF. Closing our end of
	// the pipe ends the reader whatever is left running.
	c.kill = func() {
		_ = p.Process.Kill()
		_ = out.Close()
	}
	go c.readLoop(out)
	return c, nil
}

// NewClient builds a Client over an already open connection: it reads server
// messages from r and writes to w. Close closes w and, if r is an
// io.Closer, closes it too once the server has had time to finish. It exists
// for tests and for transports other than a child process.
func NewClient(r io.Reader, w io.WriteCloser, opts ...Option) *Client {
	c := newClient(opts)
	c.stdin = w
	c.w = jsonrpc.NewWriter(w)
	if rc, ok := r.(io.Closer); ok {
		c.kill = func() { _ = rc.Close() }
	} else {
		c.kill = func() {}
	}
	go c.readLoop(r)
	return c
}

func newClient(opts []Option) *Client {
	c := &Client{timeout: defaultCallTimeout, pending: map[string]chan reply{}, done: make(chan struct{})}
	for _, o := range opts {
		o(c)
	}
	return c
}

// readLoop is the only reader of the server's output. It owns routing and,
// when the stream ends, fails every waiting call and reaps the process.
func (c *Client) readLoop(r io.Reader) {
	defer close(c.done)
	rd := jsonrpc.NewReader(r, 0)
	var endErr error
	for {
		_, msgs, err := rd.Next()
		if err != nil {
			if errors.Is(err, jsonrpc.ErrInvalid) || errors.Is(err, jsonrpc.ErrLineTooLong) {
				continue // one bad line from the server does not end the session
			}
			endErr = err
			break
		}
		for _, m := range msgs {
			c.route(m)
		}
	}
	if c.cmd != nil {
		c.waitErr = c.cmd.Wait() // after the last read, as os/exec requires
	}
	reason := errors.New("mcp: server closed its output")
	if c.waitErr != nil {
		reason = fmt.Errorf("mcp: server exited: %w", c.waitErr)
	} else if endErr != nil && !errors.Is(endErr, io.EOF) {
		reason = fmt.Errorf("mcp: read from server: %w", endErr)
	}
	c.mu.Lock()
	c.dead = reason
	for k, ch := range c.pending {
		ch <- reply{err: reason} // buffered, one send per entry
		delete(c.pending, k)
	}
	c.mu.Unlock()
}

func (c *Client) route(m *jsonrpc.Message) {
	switch m.Kind() {
	case jsonrpc.Response:
		c.mu.Lock()
		ch, ok := c.pending[m.ID.Key()]
		delete(c.pending, m.ID.Key())
		c.mu.Unlock()
		if ok {
			ch <- reply{msg: m}
		} // else: late answer to a call that timed out
	case jsonrpc.Notification:
		if c.onNotify != nil {
			c.onNotify(m.Method, m.Params)
		}
	case jsonrpc.Request:
		c.answerRequest(m)
	}
}

// answerRequest gives the minimum a server needs to carry on. The client
// offers no roots, sampling or elicitation.
func (c *Client) answerRequest(m *jsonrpc.Message) {
	resp := map[string]any{"jsonrpc": "2.0", "id": m.ID}
	switch m.Method {
	case "ping":
		resp["result"] = struct{}{}
	case "roots/list":
		resp["result"] = map[string]any{"roots": []any{}}
	default:
		resp["error"] = map[string]any{"code": methodNotFound, "message": "method not found: " + m.Method}
	}
	if b, err := json.Marshal(resp); err == nil {
		_ = c.w.WriteLine(b) // a dead pipe shows up as EOF on the read side
	}
}

// call sends one request and waits for its response, ctx, or the end of the
// server.
func (c *Client) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	id := jsonrpc.NewNumberID(c.nextID.Add(1))
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	b, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("mcp: %s: encode: %w", method, err)
	}
	ch := make(chan reply, 1)
	c.mu.Lock()
	switch {
	case c.closed:
		c.mu.Unlock()
		return nil, ErrClosed
	case c.dead != nil:
		err := c.dead
		c.mu.Unlock()
		return nil, err
	}
	c.pending[id.Key()] = ch
	c.mu.Unlock()
	forget := func() {
		c.mu.Lock()
		delete(c.pending, id.Key())
		c.mu.Unlock()
	}
	if err := c.w.WriteLine(b); err != nil {
		forget()
		return nil, fmt.Errorf("mcp: %s: %w", method, err)
	}
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, fmt.Errorf("mcp: %s: %w", method, r.err)
		}
		if r.msg.Error != nil {
			return nil, &RPCError{Code: r.msg.Error.Code, Message: r.msg.Error.Message}
		}
		return r.msg.Result, nil
	case <-ctx.Done():
		forget()
		return nil, fmt.Errorf("mcp: %s: %w", method, ctx.Err())
	}
}

func (c *Client) notify(method string) error {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method})
	if err := c.w.WriteLine(b); err != nil {
		return fmt.Errorf("mcp: %s: %w", method, err)
	}
	return nil
}

// Initialize performs the handshake: initialize, then notifications/initialized.
func (c *Client) Initialize(ctx context.Context) (*InitializeResult, error) {
	raw, err := c.call(ctx, "initialize", map[string]any{
		"protocolVersion": ProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": clientName, "version": clientVersion},
	})
	if err != nil {
		return nil, err
	}
	var res InitializeResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("mcp: initialize: bad result: %w", err)
	}
	if err := c.notify("notifications/initialized"); err != nil {
		return nil, err
	}
	return &res, nil
}

// paged calls a list method and follows nextCursor, returning the raw items
// found under key. A method-not-found answer gives an empty list.
func (c *Client) paged(ctx context.Context, method, key string) ([]json.RawMessage, error) {
	var items []json.RawMessage
	seen := map[string]bool{}
	cursor := ""
	for page := 0; ; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("mcp: %s: more than %d pages", method, maxPages)
		}
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		raw, err := c.call(ctx, method, params)
		var rpc *RPCError
		if errors.As(err, &rpc) && rpc.Code == methodNotFound {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		var res map[string]json.RawMessage
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, fmt.Errorf("mcp: %s: bad result: %w", method, err)
		}
		if v, ok := res[key]; ok {
			var part []json.RawMessage
			if err := json.Unmarshal(v, &part); err != nil {
				return nil, fmt.Errorf("mcp: %s: bad %s: %w", method, key, err)
			}
			items = append(items, part...)
		}
		next := ""
		if v, ok := res["nextCursor"]; ok {
			if err := json.Unmarshal(v, &next); err != nil {
				return nil, fmt.Errorf("mcp: %s: bad nextCursor: %w", method, err)
			}
		}
		if next == "" {
			return items, nil
		}
		if seen[next] {
			return nil, fmt.Errorf("mcp: %s: server repeated cursor %q", method, next)
		}
		seen[next] = true
		cursor = next
	}
}

// ListTools returns every tool, following nextCursor.
func (c *Client) ListTools(ctx context.Context) ([]Tool, error) {
	items, err := c.paged(ctx, "tools/list", "tools")
	if err != nil {
		return nil, err
	}
	tools := make([]Tool, len(items))
	for i, it := range items {
		if err := json.Unmarshal(it, &tools[i]); err != nil {
			return nil, fmt.Errorf("mcp: tools/list: tool %d: %w", i, err)
		}
	}
	return tools, nil
}

// ListPrompts returns the prompt definitions as raw JSON, or none if the
// server does not implement prompts.
func (c *Client) ListPrompts(ctx context.Context) ([]json.RawMessage, error) {
	return c.paged(ctx, "prompts/list", "prompts")
}

// ListResources returns the resource definitions as raw JSON, or none if the
// server does not implement resources.
func (c *Client) ListResources(ctx context.Context) ([]json.RawMessage, error) {
	return c.paged(ctx, "resources/list", "resources")
}

// CallTool runs a tool. A tool that fails in its own terms comes back as a
// result with IsError set, not as a Go error.
func (c *Client) CallTool(ctx context.Context, name string, args json.RawMessage) (*CallToolResult, error) {
	raw, err := c.call(ctx, "tools/call", CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return nil, err
	}
	var res CallToolResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("mcp: tools/call: bad result: %w", err)
	}
	return &res, nil
}

// Close closes the server's stdin, waits up to 5 s for it to finish, then
// kills it, and waits for the reader goroutine. It is safe to call more than
// once. A server killed after the grace period, or exiting non-zero, is not
// an error: the caller asked for the end.
func (c *Client) Close() error {
	c.closeOne.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		_ = c.stdin.Close()
		t := time.NewTimer(closeGrace)
		defer t.Stop()
		select {
		case <-c.done:
		case <-t.C:
			c.kill()
			<-c.done
		}
	})
	return nil
}
