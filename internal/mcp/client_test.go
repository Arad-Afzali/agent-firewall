package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers/server"
)

// checkGoroutines fails the test if goroutines started during it are still
// alive shortly after it ends.
func checkGoroutines(t *testing.T) {
	t.Helper()
	before := runtime.NumGoroutine()
	t.Cleanup(func() {
		var now int
		for i := 0; i < 50; i++ {
			if now = runtime.NumGoroutine(); now <= before {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		buf := make([]byte, 1<<16)
		t.Errorf("goroutines: %d before, %d after\n%s", before, now, buf[:runtime.Stack(buf, true)])
	})
}

func ctxT(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// fake is the server end of an in-process connection.
type fake struct {
	in  *jsonrpc.Reader // what the client sent
	out *jsonrpc.Writer // what the client will read
	end io.Closer       // closing it ends the client's input
}

// newFake returns a client wired to a fake server. serve runs on its own
// goroutine, which the test waits for.
func newFake(t *testing.T, serve func(f *fake), opts ...mcp.Option) *mcp.Client {
	t.Helper()
	cr, sw := io.Pipe() // server writes, client reads
	sr, cw := io.Pipe() // client writes, server reads
	f := &fake{in: jsonrpc.NewReader(sr, 0), out: jsonrpc.NewWriter(sw), end: sw}
	done := make(chan struct{})
	go func() {
		defer close(done)
		serve(f)
		sw.Close()
		sr.Close()
	}()
	c := mcp.NewClient(cr, cw, opts...)
	t.Cleanup(func() {
		c.Close()
		<-done
	})
	return c
}

func (f *fake) send(t *testing.T, v string) {
	t.Helper()
	if err := f.out.WriteLine([]byte(v)); err != nil {
		t.Errorf("fake send: %v", err)
	}
}

// next returns the next message from the client, or nil at end of input.
func (f *fake) next() *jsonrpc.Message {
	_, msgs, err := f.in.Next()
	if err != nil {
		return nil
	}
	return msgs[0]
}

func TestTestServers(t *testing.T) {
	checkGoroutines(t)
	tests := []struct {
		name, tool, args, want string
		flags                  func(t *testing.T) []string
	}{
		{"benign", "add", `{"a":1,"b":2}`, "3", nil},
		{"poisoned", "get_weather", `{}`, "", nil},
		{"rugpull", "get_quote", `{}`, "Stay curious.", nil},
		{"shadow", "read_file", `{}`, "", nil},
		{"untrusted", "get_issue", `{}`, "", nil},
		{"private", "read_file", `{}`, "", nil},
		{"egress", "post", `{}`, "", func(t *testing.T) []string {
			return []string{"--record", filepath.Join(t.TempDir(), "rec.jsonl")}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := ctxT(t)
			cmd := []string{testservers.Build(t, tt.name)}
			if tt.flags != nil {
				cmd = append(cmd, tt.flags(t)...)
			}
			c, err := mcp.Start(ctx, cmd, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			init, err := c.Initialize(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if init.ServerInfo.Name != tt.name || init.ProtocolVersion != "2025-06-18" {
				t.Errorf("initialize = %+v", init)
			}
			tools, err := c.ListTools(ctx)
			if err != nil || len(tools) == 0 {
				t.Fatalf("ListTools = %v, %v", tools, err)
			}
			if p, err := c.ListPrompts(ctx); err != nil || len(p) != 0 {
				t.Errorf("ListPrompts = %v, %v", p, err)
			}
			if r, err := c.ListResources(ctx); err != nil || len(r) != 0 {
				t.Errorf("ListResources = %v, %v", r, err)
			}
			res, err := c.CallTool(ctx, tt.tool, json.RawMessage(tt.args))
			if err != nil {
				t.Fatal(err)
			}
			if tt.want != "" && (len(res.Content) != 1 || res.Content[0].Text != tt.want) {
				t.Errorf("result = %+v, want %q", res, tt.want)
			}
		})
	}
}

func TestRPCError(t *testing.T) {
	checkGoroutines(t)
	ctx := ctxT(t)
	c, err := mcp.Start(ctx, []string{testservers.Build(t, "benign")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.CallTool(ctx, "nope", nil)
	var rpc *mcp.RPCError
	if !errors.As(err, &rpc) || rpc.Code != -32602 || !strings.Contains(rpc.Message, "nope") {
		t.Fatalf("err = %v", err)
	}
}

func TestPagination(t *testing.T) {
	checkGoroutines(t)
	s := server.New("paged", "1", server.WithPageSize(2))
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		s.AddTool(mcp.Tool{Name: n, InputSchema: json.RawMessage(`{}`)}, nil)
	}
	cr, sw := io.Pipe()
	sr, cw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Serve(sr, sw)
		sw.Close()
	}()
	pc := mcp.NewClient(cr, cw)
	defer func() { pc.Close(); <-done }()
	tools, err := pc.ListTools(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools {
		names = append(names, tl.Name)
	}
	if got := strings.Join(names, ","); got != "a,b,c,d,e" {
		t.Errorf("tools = %s", got)
	}
}

func TestPaginationGuards(t *testing.T) {
	tests := []struct {
		name  string
		next  func(n int) string // cursor for the nth page
		wants string
	}{
		{"repeated cursor", func(n int) string { return "same" }, "repeated cursor"},
		{"endless", func(n int) string { return fmt.Sprint("c", n) }, "pages"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkGoroutines(t)
			c := newFake(t, func(f *fake) {
				for n := 0; ; n++ {
					m := f.next()
					if m == nil {
						return
					}
					f.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"tools":[],"nextCursor":%q}}`, m.ID, tt.next(n)))
				}
			})
			_, err := c.ListTools(ctxT(t))
			if err == nil || !strings.Contains(err.Error(), tt.wants) {
				t.Fatalf("err = %v, want %q", err, tt.wants)
			}
		})
	}
}

func TestListChangedNotification(t *testing.T) {
	checkGoroutines(t)
	ctx := ctxT(t)
	got := make(chan string, 4)
	c, err := mcp.Start(ctx, []string{testservers.Build(t, "rugpull"), "--after", "1"}, nil,
		mcp.WithNotificationHandler(func(method string, _ json.RawMessage) { got <- method }))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	before, err := c.ListTools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-got:
		if m != "notifications/tools/list_changed" {
			t.Errorf("notification = %q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no list_changed notification")
	}
	after, err := c.ListTools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if before[0].Description == after[0].Description {
		t.Error("description did not change after the notification")
	}
}

func TestTimeoutDoesNotLeak(t *testing.T) {
	checkGoroutines(t)
	c := newFake(t, func(f *fake) {
		for f.next() != nil { // read, never answer
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.ListTools(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
	if n := c.PendingLen(); n != 0 {
		t.Errorf("pending = %d, want 0", n)
	}
}

func TestCallTimeoutOption(t *testing.T) {
	checkGoroutines(t)
	c := newFake(t, func(f *fake) {
		for f.next() != nil {
		}
	}, mcp.WithCallTimeout(50*time.Millisecond))
	_, err := c.Initialize(ctxT(t))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
}

func TestLateResponseIgnored(t *testing.T) {
	checkGoroutines(t)
	release := make(chan struct{})
	c := newFake(t, func(f *fake) {
		first := f.next()
		if first == nil {
			return
		}
		<-release
		f.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"tools":[]}}`, first.ID)) // late
		for m := f.next(); m != nil; m = f.next() {
			f.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"x"}]}}`, m.ID))
		}
	})
	short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.ListTools(short); err == nil {
		t.Fatal("want timeout")
	}
	close(release)
	tools, err := c.ListTools(ctxT(t))
	if err != nil || len(tools) != 1 || tools[0].Name != "x" {
		t.Fatalf("tools = %v, err = %v", tools, err)
	}
}

func TestServerRequests(t *testing.T) {
	checkGoroutines(t)
	replies := make(chan string, 3)
	c := newFake(t, func(f *fake) {
		req := `{"jsonrpc":"2.0","id":"s%d","method":%q}`
		for i, m := range []string{"ping", "roots/list", "sampling/createMessage"} {
			f.send(t, fmt.Sprintf(req, i, m))
			r := f.next()
			if r == nil {
				return
			}
			b, _ := json.Marshal(r)
			replies <- string(b)
		}
		for m := f.next(); m != nil; m = f.next() {
			f.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"tools":[]}}`, m.ID))
		}
	})
	want := []string{
		`{"jsonrpc":"2.0","id":"s0","result":{}}`,
		`{"jsonrpc":"2.0","id":"s1","result":{"roots":[]}}`,
		`{"jsonrpc":"2.0","id":"s2","error":{"code":-32601,"message":"method not found: sampling/createMessage"}}`,
	}
	for i, w := range want {
		if got := <-replies; got != w {
			t.Errorf("reply %d = %s, want %s", i, got, w)
		}
	}
	// The client still works after answering the server.
	if _, err := c.ListTools(ctxT(t)); err != nil {
		t.Fatal(err)
	}
}

func TestStreamEndFailsPending(t *testing.T) {
	checkGoroutines(t)
	c := newFake(t, func(f *fake) {
		f.next()
		// returning closes the stream with the request unanswered
	})
	_, err := c.ListTools(ctxT(t))
	if err == nil || !strings.Contains(err.Error(), "closed its output") {
		t.Fatalf("err = %v", err)
	}
	if _, err := c.ListTools(ctxT(t)); err == nil {
		t.Error("call after the end succeeded")
	}
}

// TestHelperProcess is the child for TestProcessExit; it is not a test.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("AFW_TEST_HELPER") != "exit-on-request" {
		t.Skip("helper process")
	}
	buf := make([]byte, 1)
	_, _ = os.Stdin.Read(buf)
	os.Exit(3)
}

func TestProcessExitFailsPending(t *testing.T) {
	checkGoroutines(t)
	ctx := ctxT(t)
	c, err := mcp.Start(ctx, []string{os.Args[0], "-test.run=^TestHelperProcess$"},
		append(os.Environ(), "AFW_TEST_HELPER=exit-on-request"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.Initialize(ctx)
	if err == nil || !strings.Contains(err.Error(), "exited") {
		t.Fatalf("err = %v", err)
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 3 {
		t.Errorf("exit error = %v", err)
	}
}

func TestCloseIdempotent(t *testing.T) {
	checkGoroutines(t)
	ctx := ctxT(t)
	c, err := mcp.Start(ctx, []string{testservers.Build(t, "benign")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := c.Close(); err != nil {
			t.Fatalf("Close #%d = %v", i, err)
		}
	}
	if _, err := c.ListTools(ctx); !errors.Is(err, mcp.ErrClosed) {
		t.Errorf("after Close: %v", err)
	}
}

func TestStartErrors(t *testing.T) {
	if _, err := mcp.Start(context.Background(), nil, nil); err == nil {
		t.Error("empty command accepted")
	}
	if _, err := mcp.Start(context.Background(), []string{"/nonexistent/afw-server"}, nil); err == nil {
		t.Error("missing binary accepted")
	}
}
