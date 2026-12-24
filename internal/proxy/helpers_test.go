package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
)

// TestMain doubles as a tiny MCP-less child process: tests start the test
// binary itself with AFW_TEST_CHILD set to pick a behaviour.
func TestMain(m *testing.M) {
	if mode := os.Getenv("AFW_TEST_CHILD"); mode != "" {
		os.Exit(childMain(mode))
	}
	os.Exit(m.Run())
}

func childMain(mode string) int {
	switch mode {
	case "exit3":
		return 3
	case "cat":
		_, _ = io.Copy(os.Stdout, os.Stdin)
	case "sleep": // ignores stdin closing
		time.Sleep(time.Minute)
	case "stderr":
		os.Stderr.WriteString("child says hello\n")
	case "burst": // writes a lot, then exits at once
		w := bufio.NewWriter(os.Stdout)
		for i := 0; i < 2000; i++ {
			w.WriteString(`{"jsonrpc":"2.0","method":"n"}` + "\n")
		}
		w.Flush()
	case "grandchild": // exits but leaves a process holding stdout
		c := exec.Command("sleep", "5")
		c.Stdout = os.Stdout
		if err := c.Start(); err != nil {
			return 1
		}
	case "sigterm": // exit 7 when SIGTERM arrives
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGTERM)
		os.Stdout.WriteString(`{"jsonrpc":"2.0","method":"ready"}` + "\n")
		<-c
		return 7
	}
	return 0
}

// helperCmd is the command line that runs childMain(mode).
func helperCmd(mode string) ([]string, []string) {
	return []string{os.Args[0]}, append(os.Environ(), "AFW_TEST_CHILD="+mode)
}

// lockedBuffer is a bytes.Buffer safe for a writer goroutine and a reader.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// lines splits output into its non-empty lines.
func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

// assertProtocol fails unless every line of out is a valid JSON-RPC message:
// invariant 1, nothing but protocol on stdout.
func assertProtocol(t *testing.T, what, out string) {
	t.Helper()
	if out == "" {
		return
	}
	if !strings.HasSuffix(out, "\n") {
		t.Errorf("%s: output does not end in a newline: %q", what, out)
	}
	rd := jsonrpc.NewReader(strings.NewReader(out), 0)
	n := 0
	for {
		_, _, err := rd.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Errorf("%s: invalid protocol line: %v in %q", what, err, out)
			return
		}
		n++
	}
	if n != len(lines(out)) {
		t.Errorf("%s: %d messages for %d lines", what, n, len(lines(out)))
	}
}

// checkGoroutines fails the test if goroutines started during it are still
// alive shortly after it ends.
func checkGoroutines(t *testing.T) {
	t.Helper()
	before := runtime.NumGoroutine()
	t.Cleanup(func() {
		var now int
		for i := 0; i < 100; i++ {
			if now = runtime.NumGoroutine(); now <= before {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		buf := make([]byte, 1<<16)
		t.Errorf("goroutines: %d before, %d after\n%s", before, now, buf[:runtime.Stack(buf, true)])
	})
}

// readEvents returns the audit events written so far.
func readEvents(t *testing.T, path string) []map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]string
	for _, l := range lines(string(b)) {
		var ev map[string]string
		if err := json.Unmarshal([]byte(l), &ev); err != nil {
			t.Fatalf("bad audit line %q: %v", l, err)
		}
		out = append(out, ev)
	}
	return out
}

func eventNames(evs []map[string]string) []string {
	var n []string
	for _, e := range evs {
		n = append(n, e["event"])
	}
	return n
}

// rig runs the pumps over fixed input, with no child process.
type rig struct {
	t        *testing.T
	p        *proxy
	toServer lockedBuffer
	toClient lockedBuffer
	logPath  string
	stderr   lockedBuffer
	log      *audit.Logger
}

func newRig(t *testing.T, mode Mode, insp Inspector) *rig {
	t.Helper()
	r := &rig{t: t, logPath: filepath.Join(t.TempDir(), "audit.jsonl")}
	log, err := audit.Open(r.logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	r.log = log
	r.p = newProxy(Options{Name: "rig", Audit: log, Mode: mode, Inspector: insp, MaxLine: 200, Stderr: &r.stderr}, &r.toServer, &r.toClient)
	t.Cleanup(func() {
		r.p.withdrawAll(true)
		r.p.wg.Wait()
	})
	return r
}

// client feeds lines as if the client had sent them, and waits for the pump.
func (r *rig) client(in ...string) {
	r.t.Helper()
	if err := r.p.pumpClient(context.Background(), strings.NewReader(strings.Join(in, "\n")+"\n")); err != nil {
		r.t.Fatal(err)
	}
}

// server feeds lines as if the server had sent them.
func (r *rig) server(in ...string) {
	r.t.Helper()
	if err := r.p.pumpServer(context.Background(), strings.NewReader(strings.Join(in, "\n")+"\n")); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) events() []map[string]string { return readEvents(r.t, r.logPath) }

// finish checks invariant 1 on what the client would have seen.
func (r *rig) finish() {
	r.t.Helper()
	assertProtocol(r.t, "client stdout", r.toClient.String())
}

// fakeInspector adapts functions to Inspector.
type fakeInspector struct {
	c2s func(*jsonrpc.Message) Decision
	s2c func(*jsonrpc.Message, *Pending) Decision
}

func (f fakeInspector) ClientToServer(_ context.Context, m *jsonrpc.Message) Decision {
	if f.c2s == nil {
		return Decision{}
	}
	return f.c2s(m)
}

func (f fakeInspector) ServerToClient(_ context.Context, m *jsonrpc.Message, req *Pending) Decision {
	if f.s2c == nil {
		return Decision{}
	}
	return f.s2c(m, req)
}
