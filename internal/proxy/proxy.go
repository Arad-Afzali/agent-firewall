// Package proxy relays one MCP client's stdio to one MCP server process and
// lets an Inspector look at, change or block every message on the way.
package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
)

// Mode decides what the proxy does when it cannot vouch for a message.
type Mode int

const (
	// Enforce fails closed: invalid frames, inspector panics and inspector
	// verdicts block the message. It is the zero value on purpose.
	Enforce Mode = iota
	// Monitor never changes traffic: everything is forwarded, problems are
	// only logged.
	Monitor
)

// String returns "enforce" or "monitor".
func (m Mode) String() string {
	if m == Monitor {
		return "monitor"
	}
	return "enforce"
}

const (
	defaultStdinGrace = 5 * time.Second
	defaultDrainGrace = 2 * time.Second
	defaultAskTimeout = 120 * time.Second
)

// Options configures Run.
type Options struct {
	Name    string   // server name, used in the audit log
	Session string   // audit session id; empty uses the process id
	Command []string // the server: program and arguments
	Env     []string // nil inherits the current environment

	// Stdin is the client's output. Run closes it, if it is an io.Closer,
	// once the server has exited, to stop reading.
	Stdin io.Reader
	// Stdout is the client's input. Only protocol lines are written to it.
	Stdout io.Writer
	// Stderr receives the server's stderr and the proxy's own warnings.
	Stderr io.Writer

	Audit     *audit.Logger // nil discards
	Mode      Mode
	MaxLine   int       // longest accepted line in bytes; 0 means 32 MiB
	Inspector Inspector // nil forwards everything

	// Signals, when set, are forwarded to the server process. The CLI passes
	// NotifySignals(); tests leave it nil so no handler is installed.
	Signals <-chan os.Signal

	// StdinGrace is how long the server gets to exit after the client closed
	// its stdin before it is killed. 0 means 5 s.
	StdinGrace time.Duration
	// DrainGrace is how long Run waits for the server's stdout to end after
	// the server exited. A grandchild that kept the pipe open would otherwise
	// hold Run forever. 0 means 2 s.
	DrainGrace time.Duration
	// AskTimeout is how long a held call waits for the client's answer to
	// elicitation/create before denying it. 0 means 120 s.
	AskTimeout time.Duration
}

func (o Options) normalize() (Options, error) {
	if len(o.Command) == 0 || o.Command[0] == "" {
		return o, errors.New("proxy: empty command")
	}
	if o.Stdin == nil || o.Stdout == nil {
		return o, errors.New("proxy: stdin and stdout are required")
	}
	if o.Stderr == nil {
		o.Stderr = io.Discard
	}
	if o.Audit == nil {
		o.Audit = audit.Discard
	}
	if o.Inspector == nil {
		o.Inspector = noopInspector{}
	}
	if o.StdinGrace <= 0 {
		o.StdinGrace = defaultStdinGrace
	}
	if o.DrainGrace <= 0 {
		o.DrainGrace = defaultDrainGrace
	}
	if o.AskTimeout <= 0 {
		o.AskTimeout = defaultAskTimeout
	}
	return o, nil
}

// proxy is the state both pumps share.
type proxy struct {
	name    string
	session string
	mode    Mode
	audit   *audit.Logger
	insp    Inspector
	maxLine int
	stderr  io.Writer

	toServer *jsonrpc.Writer
	toClient *jsonrpc.Writer

	c2s *pendingTable // client requests the server has not answered
	s2c *pendingTable // server requests the client has not answered
	own *ownRequests

	askTimeout time.Duration
	canAsk     atomic.Bool
	heldMu     sync.Mutex
	held       map[string]*heldCall
	closing    bool // guarded by heldMu
	resultAsks *resultAskTable
	resolveMu  sync.Mutex
	wg         sync.WaitGroup

	quit     chan struct{} // closed when Run is done
	quitOnce sync.Once
}

// newProxy builds the shared state over two destinations. Run passes the
// child's stdin and the client's stdout; tests pass buffers.
func newProxy(o Options, server, client io.Writer) *proxy {
	if o.Inspector == nil {
		o.Inspector = noopInspector{}
	}
	if o.Stderr == nil {
		o.Stderr = io.Discard
	}
	if o.Audit == nil {
		o.Audit = audit.Discard
	}
	if o.AskTimeout <= 0 {
		o.AskTimeout = defaultAskTimeout
	}
	return &proxy{
		name:       o.Name,
		session:    defaultSession(o.Session),
		mode:       o.Mode,
		audit:      o.Audit,
		insp:       o.Inspector,
		maxLine:    o.MaxLine,
		stderr:     o.Stderr,
		toServer:   jsonrpc.NewWriter(server),
		toClient:   jsonrpc.NewWriter(client),
		c2s:        newPendingTable(),
		s2c:        newPendingTable(),
		own:        newOwnRequests(),
		askTimeout: o.AskTimeout,
		held:       map[string]*heldCall{},
		resultAsks: newResultAskTable(),
		quit:       make(chan struct{}),
	}
}

func (p *proxy) closeQuit() {
	p.quitOnce.Do(func() { close(p.quit) })
}

func (p *proxy) log(event, detail string) {
	err := p.audit.Log(audit.Event{Session: p.session, Server: p.name, Event: event, Detail: detail})
	if err != nil {
		fmt.Fprintf(p.stderr, "afw: audit: %v\n", err)
	}
}

// send encodes m and writes it as one line to w.
func (p *proxy) send(w *jsonrpc.Writer, m *jsonrpc.Message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("encode: %w", err)
	}
	return w.WriteLine(b)
}

// defaultSession returns s if set, otherwise the current process id.
func defaultSession(s string) string {
	if s != "" {
		return s
	}
	return strconv.Itoa(os.Getpid())
}

// errorReply answers request id with a JSON-RPC error.
func errorReply(id *jsonrpc.ID, code int, msg string) *jsonrpc.Message {
	return &jsonrpc.Message{JSONRPC: "2.0", ID: id, Error: &jsonrpc.Error{Code: code, Message: msg}}
}
