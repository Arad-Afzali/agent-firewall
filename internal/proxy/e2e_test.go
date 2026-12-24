package proxy

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
)

var benignScript = []string{
	`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
	`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
	`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"add","arguments":{"a":2,"b":40}}}`,
	`{"jsonrpc":"2.0","id":"four","method":"tools/call","params":{"name":"echo","arguments":{"text":"héllo  A"}}}`,
	`{"jsonrpc":"2.0","id":5,"method":"ping"}`,
	`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"nope"}}`,
}

// direct runs the server with no proxy and returns every line it prints.
func direct(t *testing.T, bin string, script []string) []string {
	t.Helper()
	cmd := exec.Command(bin)
	cmd.Stdin = strings.NewReader(strings.Join(script, "\n") + "\n")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	return lines(out.String())
}

func TestByteIdenticalToDirectRun(t *testing.T) {
	checkGoroutines(t)
	bin := testservers.Build(t, "benign")
	want := direct(t, bin, benignScript)

	s := startRun(t, context.Background(), []string{bin}, nil, nil)
	var got []string
	for _, line := range benignScript {
		if _, err := io.WriteString(s.in, line+"\n"); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(line, `"id"`) { // requests have a reply, the notification has none
			resp, err := s.out.ReadString('\n')
			if err != nil {
				t.Fatalf("after %s: %v", line, err)
			}
			got = append(got, strings.TrimSuffix(resp, "\n"))
		}
	}
	s.in.Close()
	if rest := s.readAll(); rest != "" {
		t.Errorf("extra output: %q", rest)
	}
	s.wait()
	if s.code != 0 || s.err != nil {
		t.Errorf("code %d err %v", s.code, s.err)
	}
	if !equal(got, want) {
		t.Errorf("through the proxy:\n%q\ndirect:\n%q", got, want)
	}
	assertProtocol(t, "client stdout", strings.Join(got, "\n")+"\n")
}

func TestThroughAfwBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	checkGoroutines(t)
	root := moduleRoot(t)
	afw := filepath.Join(t.TempDir(), "afw")
	build := exec.Command("go", "build", "-o", afw, "./cmd/afw")
	build.Dir = root
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	bin := testservers.Build(t, "benign")
	home := t.TempDir()
	env := append(os.Environ(), "AFW_HOME="+home)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := mcp.Start(ctx, []string{afw, "proxy", "--name", "b", "--", bin}, env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	tools, err := c.ListTools(ctx)
	if err != nil || len(tools) != 2 {
		t.Fatalf("tools = %v, %v", tools, err)
	}
	res, err := c.CallTool(ctx, "add", []byte(`{"a":1,"b":2}`))
	if err != nil || len(res.Content) != 1 || res.Content[0].Text != "3" {
		t.Fatalf("add = %+v, %v", res, err)
	}
	c.Close()

	evs := readEvents(t, filepath.Join(home, "state", "audit.jsonl"))
	if got := eventNames(evs); !equal(got, []string{"proxy.start", "pin.new", "call.allow", "sidecar.down", "proxy.exit"}) {
		t.Errorf("events = %v", got)
	}
	// Every event in the log shares the same session key.
	if len(evs) > 0 {
		sess := evs[0]["session"]
		if sess == "" {
			t.Errorf("first event has empty session: %+v", evs[0])
		}
		for i, ev := range evs {
			if ev["session"] != sess {
				t.Errorf("event[%d] session = %q, want %q (%+v)", i, ev["session"], sess, ev)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(home, "config", "afw.lock")); err != nil {
		t.Errorf("lock file: %v", err)
	}
}

func TestAfwBinaryExitCode(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	afw := filepath.Join(t.TempDir(), "afw")
	build := exec.Command("go", "build", "-o", afw, "./cmd/afw")
	build.Dir = moduleRoot(t)
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	cmd := exec.Command(afw, "proxy", "--name", "x", "--", "sh", "-c", "exit 3")
	cmd.Env = append(os.Environ(), "AFW_HOME="+t.TempDir())
	cmd.Stdin = strings.NewReader("")
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	var ee *exec.ExitError
	if !asExit(err, &ee) || ee.ExitCode() != 3 {
		t.Errorf("err = %v, want exit status 3", err)
	}
	if out.Len() != 0 {
		t.Errorf("stdout = %q", out.String())
	}
}

func asExit(err error, target **exec.ExitError) bool {
	ee, ok := err.(*exec.ExitError)
	*target = ee
	return ok
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	d, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d
		}
		if p := filepath.Dir(d); p != d {
			d = p
			continue
		}
		t.Fatal("go.mod not found")
	}
}
