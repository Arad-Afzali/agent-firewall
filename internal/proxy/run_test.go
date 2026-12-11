package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
)

// session is a Run in progress with pipes for the client side.
type session struct {
	t      *testing.T
	in     *io.PipeWriter // what the client types
	out    *bufio.Reader  // what the client reads
	outR   *io.PipeReader
	stderr lockedBuffer
	done   chan struct{}
	code   int
	err    error
}

// startRun runs the proxy over a helper child. Run's goroutines are all
// accounted for by checkGoroutines.
func startRun(t *testing.T, ctx context.Context, cmd, env []string, mut func(*Options)) *session {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	s := &session{t: t, in: inW, out: bufio.NewReader(outR), outR: outR, done: make(chan struct{})}
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := audit.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	o := Options{
		Name: "test", Command: cmd, Env: env, Stdin: inR, Stdout: outW, Stderr: &s.stderr, Audit: log,
		StdinGrace: 5 * time.Second, DrainGrace: 300 * time.Millisecond,
	}
	if mut != nil {
		mut(&o)
	}
	go func() {
		defer close(s.done)
		s.code, s.err = Run(ctx, o)
		outW.Close()
		log.Close()
	}()
	t.Cleanup(func() { inW.Close(); outR.Close() })
	return s
}

// readAll reads what the client would see until the proxy closes its output.
func (s *session) readAll() string {
	s.t.Helper()
	b, err := io.ReadAll(s.out)
	if err != nil {
		s.t.Fatal(err)
	}
	return string(b)
}

func (s *session) wait() {
	s.t.Helper()
	select {
	case <-s.done:
	case <-time.After(10 * time.Second):
		s.t.Fatal("Run did not return")
	}
}

func TestExitCodes(t *testing.T) {
	tests := []struct {
		mode     string
		wantCode int
	}{
		{"exit3", 3},
		{"cat", 0},
	}
	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			checkGoroutines(t)
			cmd, env := helperCmd(tt.mode)
			s := startRun(t, context.Background(), cmd, env, nil)
			if tt.mode == "cat" {
				s.in.Close() // the client goes away
			}
			s.wait()
			if s.err != nil || s.code != tt.wantCode {
				t.Errorf("code %d err %v, want %d", s.code, s.err, tt.wantCode)
			}
		})
	}
}

func TestClientClosesStdin(t *testing.T) {
	checkGoroutines(t)
	cmd, env := helperCmd("cat")
	s := startRun(t, context.Background(), cmd, env, nil)
	line := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	if _, err := io.WriteString(s.in, line+"\n"); err != nil {
		t.Fatal(err)
	}
	got, err := s.out.ReadString('\n') // cat echoes it
	if err != nil || strings.TrimSpace(got) != line {
		t.Fatalf("echo = %q, %v", got, err)
	}
	s.in.Close()
	s.wait()
	if s.code != 0 || s.err != nil {
		t.Errorf("code %d err %v", s.code, s.err)
	}
}

func TestStubbornChildIsKilled(t *testing.T) {
	checkGoroutines(t)
	cmd, env := helperCmd("sleep")
	s := startRun(t, context.Background(), cmd, env, func(o *Options) { o.StdinGrace = 300 * time.Millisecond })
	start := time.Now()
	s.in.Close()
	s.wait()
	if s.code != 128+int(syscall.SIGKILL) {
		t.Errorf("code = %d, want 137", s.code)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}

func TestContextCancelKillsChild(t *testing.T) {
	checkGoroutines(t)
	ctx, cancel := context.WithCancel(context.Background())
	cmd, env := helperCmd("sleep")
	s := startRun(t, ctx, cmd, env, nil)
	time.Sleep(100 * time.Millisecond)
	cancel()
	s.wait()
	if !errors.Is(s.err, context.Canceled) || s.code == 0 {
		t.Errorf("code %d err %v", s.code, s.err)
	}
}

func TestOutputIsDrainedAfterExit(t *testing.T) {
	checkGoroutines(t)
	cmd, env := helperCmd("burst")
	s := startRun(t, context.Background(), cmd, env, nil)
	out := s.readAll() // the child is already gone; the lines must all arrive
	s.wait()
	if n := len(lines(out)); n != 2000 {
		t.Errorf("got %d lines, want 2000", n)
	}
	assertProtocol(t, "client stdout", out)
}

func TestGrandchildHoldingStdout(t *testing.T) {
	checkGoroutines(t)
	cmd, env := helperCmd("grandchild")
	start := time.Now()
	s := startRun(t, context.Background(), cmd, env, func(o *Options) { o.Stderr = nil })
	s.readAll()
	s.wait()
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("Run waited %v for a grandchild", d)
	}
	if s.code != 0 {
		t.Errorf("code = %d", s.code)
	}
}

func TestStderrIsCopied(t *testing.T) {
	checkGoroutines(t)
	cmd, env := helperCmd("stderr")
	s := startRun(t, context.Background(), cmd, env, nil)
	s.readAll()
	s.wait()
	if got := s.stderr.String(); !strings.Contains(got, "child says hello") {
		t.Errorf("stderr = %q", got)
	}
}

func TestSignalsAreForwarded(t *testing.T) {
	checkGoroutines(t)
	sigs := make(chan os.Signal, 1)
	cmd, env := helperCmd("sigterm")
	s := startRun(t, context.Background(), cmd, env, func(o *Options) { o.Signals = sigs })
	if line, err := s.out.ReadString('\n'); err != nil || !strings.Contains(line, "ready") {
		t.Fatalf("no ready line: %q %v", line, err)
	}
	sigs <- syscall.SIGTERM
	s.wait()
	if s.code != 7 {
		t.Errorf("code = %d, want 7", s.code)
	}
}

func TestStartErrors(t *testing.T) {
	tests := []struct {
		name string
		o    Options
	}{
		{"no command", Options{Stdin: strings.NewReader(""), Stdout: io.Discard}},
		{"missing program", Options{Command: []string{"/nonexistent/afw-test"}, Stdin: strings.NewReader(""), Stdout: io.Discard}},
		{"no stdin", Options{Command: []string{"true"}, Stdout: io.Discard}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, err := Run(context.Background(), tt.o)
			if err == nil || code == 0 {
				t.Errorf("code %d err %v", code, err)
			}
		})
	}
}

func TestAuditEvents(t *testing.T) {
	checkGoroutines(t)
	logPath := filepath.Join(t.TempDir(), "a.jsonl")
	log, err := audit.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd, env := helperCmd("exit3")
	cmd = append(cmd, "-test.run=XXX", "--token=hunter2")
	inR, _ := io.Pipe()
	code, err := Run(context.Background(), Options{Name: "named", Command: cmd, Env: env, Stdin: inR, Stdout: io.Discard, Audit: log})
	if err != nil || code != 3 {
		t.Fatalf("code %d err %v", code, err)
	}
	evs := readEvents(t, logPath)
	if got := eventNames(evs); !equal(got, []string{"proxy.start", "proxy.exit"}) {
		t.Fatalf("events = %v", got)
	}
	if evs[0]["server"] != "named" || !strings.Contains(evs[1]["detail"], "3") {
		t.Errorf("events = %v", evs)
	}
	for _, e := range evs {
		for _, v := range e {
			if strings.Contains(v, "hunter2") || strings.Contains(v, "test.run") {
				t.Errorf("arguments leaked into the audit log: %v", e)
			}
		}
	}
}
