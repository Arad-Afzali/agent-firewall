package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/scan"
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
		{"bad format", []string{"--format", "xml"}, 2, "unknown format"},
		{"bad fail-on", []string{"--fail-on", "bogus"}, 2, "invalid --fail-on"},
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

func TestScanPoisonedAndFormats(t *testing.T) {
	poisoned := testservers.Build(t, "poisoned")
	benign := testservers.Build(t, "benign")

	t.Run("poisoned fails on high with exit 3", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := scanMain([]string{"--fail-on", "high", "--", poisoned}, &out, &errOut, t.TempDir(), t.TempDir(), 10*time.Second)
		if code != 3 {
			t.Fatalf("exit %d, want 3 (stderr: %s)", code, errOut.String())
		}
		for _, want := range []string{"AFW-D001", "AFW-D004", "AFW-D006", "summary:"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("table output missing %q:\n%s", want, out.String())
			}
		}
	})

	t.Run("poisoned default fail-on exits 3", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := scanMain([]string{"--", poisoned}, &out, &errOut, t.TempDir(), t.TempDir(), 10*time.Second)
		if code != 3 {
			t.Fatalf("exit %d, want 3", code)
		}
	})

	t.Run("json format on benign exits 0 with tools", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := scanMain([]string{"--format", "json", "--", benign}, &out, &errOut, t.TempDir(), t.TempDir(), 10*time.Second)
		if code != 0 {
			t.Fatalf("exit %d, want 0 (stderr: %s)", code, errOut.String())
		}
		var rep scan.JSONReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("invalid json: %v\n%s", err, out.String())
		}
		if len(rep.Servers) != 1 || len(rep.Servers[0].Tools) != 2 || len(rep.Findings) != 0 {
			t.Errorf("unexpected json report: %+v", rep)
		}
	})

	t.Run("sarif format on poisoned config exits 3", func(t *testing.T) {
		home, cwd := t.TempDir(), t.TempDir()
		cfgPath := filepath.Join(home, ".claude.json")
		cfg, err := json.Marshal(map[string]any{
			"mcpServers": map[string]any{
				"poisoned": map[string]any{"command": poisoned},
			},
		})
		if err != nil {
			t.Fatalf("marshal cfg: %v", err)
		}
		if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
			t.Fatalf("write cfg: %v", err)
		}

		var out, errOut bytes.Buffer
		code := scanMain([]string{"--format", "sarif", "--fail-on", "high"}, &out, &errOut, home, cwd, 10*time.Second)
		if code != 3 {
			t.Fatalf("exit %d, want 3 (stderr: %s)", code, errOut.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("invalid sarif json: %v\n%s", err, out.String())
		}
		if doc["version"] != "2.1.0" {
			t.Errorf("sarif version = %v, want 2.1.0", doc["version"])
		}
		if !strings.Contains(out.String(), ".claude.json") {
			t.Errorf("sarif output missing config artifact location:\n%s", out.String())
		}
	})

	t.Run("empty scan outputs valid json and sarif", func(t *testing.T) {
		for _, format := range []string{"json", "sarif"} {
			var out, errOut bytes.Buffer
			code := scanMain([]string{"--format", format}, &out, &errOut, t.TempDir(), t.TempDir(), 5*time.Second)
			if code != 0 {
				t.Fatalf("format=%s exit %d, want 0 (stderr: %s)", format, code, errOut.String())
			}
			var doc map[string]any
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
				t.Fatalf("format=%s produced invalid json: %v\n%s", format, err, out.String())
			}
		}
	})
}
