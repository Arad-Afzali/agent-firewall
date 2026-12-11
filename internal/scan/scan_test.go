package scan

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/clientcfg"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
)

func srv(name, scope, cmd string, args ...string) clientcfg.Server {
	return clientcfg.Server{Client: "cursor", Name: name, Scope: scope, Command: cmd, Args: args}
}

func toolNames(r Result) string {
	var n []string
	for _, t := range r.Tools {
		n = append(n, t.Name)
	}
	return strings.Join(n, ",")
}

func TestRunBenign(t *testing.T) {
	bin := testservers.Build(t, "benign")
	rs := Run(context.Background(), []clientcfg.Server{srv("a", "user", bin)}, Options{})
	if rs[0].Status != StatusOK || toolNames(rs[0]) != "add,echo" {
		t.Errorf("got %+v", rs[0])
	}
}

func TestMissingCommandDoesNotStopOthers(t *testing.T) {
	bin := testservers.Build(t, "benign")
	rs := Run(context.Background(), []clientcfg.Server{
		srv("gone", "user", "/nonexistent/afw-test-cmd"),
		srv("good", "user", bin),
	}, Options{})
	if rs[0].Status != StatusError || rs[1].Status != StatusOK {
		t.Errorf("got %v and %v", rs[0].Status, rs[1].Status)
	}
	if !Failed(rs) {
		t.Error("Failed() = false")
	}
}

func TestHangTimesOut(t *testing.T) {
	start := time.Now()
	rs := Run(context.Background(), []clientcfg.Server{srv("hang", "user", "sleep", "30")},
		Options{Timeout: 300 * time.Millisecond})
	if rs[0].Status != StatusError {
		t.Errorf("status %v", rs[0].Status)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
}

// marker returns a server that creates a file when started.
func marker(t *testing.T, name, scope string) (clientcfg.Server, string) {
	t.Helper()
	m := filepath.Join(t.TempDir(), "ran")
	return srv(name, scope, "sh", "-c", "touch "+m), m
}

func TestNoExecStartsNothing(t *testing.T) {
	s, m := marker(t, "x", "user")
	p, pm := marker(t, "y", "project")
	rs := Run(context.Background(), []clientcfg.Server{s, p}, Options{NoExec: true, Project: true})
	for _, f := range []string{m, pm} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s was created", f)
		}
	}
	for _, r := range rs {
		if r.Status != StatusNotStarted {
			t.Errorf("status %v", r.Status)
		}
	}
}

func TestProjectNeedsFlag(t *testing.T) {
	p, m := marker(t, "y", "project")
	rs := Run(context.Background(), []clientcfg.Server{p}, Options{Timeout: 2 * time.Second})
	if _, err := os.Stat(m); err == nil {
		t.Fatal("project server started without --project")
	}
	if rs[0].Status != StatusNotStarted || !strings.Contains(rs[0].Message, "--project") {
		t.Errorf("got %+v", rs[0])
	}
	// With the flag it starts (and then fails the handshake, which is fine).
	Run(context.Background(), []clientcfg.Server{p}, Options{Timeout: 2 * time.Second, Project: true})
	if _, err := os.Stat(m); err != nil {
		t.Error("project server not started with --project")
	}
}

func TestRemoteNotStarted(t *testing.T) {
	s := clientcfg.Server{Name: "r", Remote: true, URL: "https://mcp.example.com", Command: "sh"}
	if rs := Run(context.Background(), []clientcfg.Server{s}, Options{}); rs[0].Status != StatusRemote {
		t.Errorf("status %v", rs[0].Status)
	}
}

func TestSanitize(t *testing.T) {
	tests := []struct {
		in   string
		max  int
		want string
	}{
		{"add", 80, "add"},
		{"a\x1b[31mred", 80, "a?[31mred"},
		{"x\u202ey", 80, "x?y"},
		{"a\nb\x00", 80, "a?b?"},
		{strings.Repeat("a", 100), 5, "aaaaa..."},
	}
	for _, tt := range tests {
		if got := Sanitize(tt.in, tt.max); got != tt.want {
			t.Errorf("Sanitize(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestTableSanitisesAndHidesSecrets(t *testing.T) {
	s := clientcfg.Server{
		Client: "cursor", Scope: "user", Name: "evil", Command: "/home/user/bin/evil",
		Args: []string{"--api-key", "sk-ARGSECRET456"},
		Env:  map[string]string{"TOKEN": "sk-test-SECRET123"},
	}
	r := Result{Server: s, Status: StatusOK,
		Tools: []mcp.Tool{{Name: "x\x1b[31mred"}, {Name: strings.Repeat("n", 200)}}}
	var b bytes.Buffer
	WriteTable(&b, []Result{r})
	out := b.String()
	if strings.Contains(out, "\x1b") {
		t.Error("escape character in output")
	}
	for _, secret := range []string{"SECRET123", "ARGSECRET456", "--api-key", "TOKEN"} {
		if strings.Contains(out, secret) {
			t.Errorf("output contains %q", secret)
		}
	}
	if !strings.Contains(out, "x?[31mred") || !strings.Contains(out, "evil") {
		t.Errorf("output: %q", out)
	}
	if strings.Contains(out, strings.Repeat("n", 100)) {
		t.Error("long tool name not truncated")
	}
}
