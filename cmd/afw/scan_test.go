package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
)

func TestScanAdHoc(t *testing.T) {
	bin := testservers.Build(t, "benign")
	var out, errOut bytes.Buffer
	code := scanMain([]string{"--", bin}, &out, &errOut, t.TempDir(), t.TempDir(), 10*time.Second)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	for _, want := range []string{"add", "echo", "cli"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestScanExitCodes(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran")
	cfg := `{"mcpServers":{"m":{"command":"sh","args":["-c","touch ` + marker + `"],"env":{"K":"sk-test-SECRET123"}}}}`
	os.WriteFile(filepath.Join(cwd, ".mcp.json"), []byte(cfg), 0o600)

	tests := []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string
	}{
		{"bad client", []string{"--client", "vim"}, 2, "unknown --client"},
		{"stray arg", []string{"foo"}, 2, "after --"},
		{"nothing after dashes", []string{"--"}, 2, "no command after --"},
		{"project config not started", nil, 0, "use --project"},
		{"no-exec", []string{"--no-exec", "--project"}, 0, "--no-exec"},
		{"missing command", []string{"--", "/nonexistent/afw-test-cmd"}, 1, "error"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := scanMain(tt.args, &out, &errOut, home, cwd, 2*time.Second)
			if code != tt.wantCode {
				t.Errorf("exit %d, want %d", code, tt.wantCode)
			}
			all := out.String() + errOut.String()
			if !strings.Contains(all, tt.wantOut) {
				t.Errorf("output lacks %q:\n%s", tt.wantOut, all)
			}
			if strings.Contains(all, "SECRET123") {
				t.Error("env value printed")
			}
		})
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("project server was started")
	}
}
