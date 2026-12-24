package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
)

func TestInstallUninstallCLIUsageAndEmpty(t *testing.T) {
	tests := []struct {
		name     string
		cmd      string
		args     []string
		wantCode int
		wantOut  string
	}{
		{"install help", "install", []string{"-h"}, 0, "usage: afw install"},
		{"install bad client", "install", []string{"--client", "vim"}, 2, "unknown --client"},
		{"install stray arg", "install", []string{"extra"}, 2, "unexpected argument"},
		{"install bad flag", "install", []string{"--nope"}, 2, "not defined"},
		{"uninstall help", "uninstall", []string{"-h"}, 0, "usage: afw uninstall"},
		{"uninstall bad client", "uninstall", []string{"--client", "vim"}, 2, "unknown --client"},
		{"uninstall stray arg", "uninstall", []string{"extra"}, 2, "unexpected argument"},
		{"uninstall bad flag", "uninstall", []string{"--nope"}, 2, "not defined"},
		{"install nothing found", "install", nil, 0, "no MCP servers found"},
		{"uninstall nothing found", "uninstall", nil, 0, "no installed MCP servers found"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AFW_HOME", filepath.Join(t.TempDir(), "afw-home"))
			var out, errOut bytes.Buffer
			var code int
			if tc.cmd == "install" {
				code = installMain(tc.args, &out, &errOut, t.TempDir(), t.TempDir(), "/usr/local/bin/afw")
			} else {
				code = uninstallMain(tc.args, &out, &errOut, t.TempDir(), t.TempDir())
			}
			if code != tc.wantCode {
				t.Errorf("code = %d, want %d (out=%q err=%q)", code, tc.wantCode, out.String(), errOut.String())
			}
			all := out.String() + errOut.String()
			if !strings.Contains(all, tc.wantOut) {
				t.Errorf("output %q missing %q", all, tc.wantOut)
			}
		})
	}

	// Main help lists install and uninstall.
	var out, errOut bytes.Buffer
	if code := run([]string{"help"}, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), "afw install") ||
		!strings.Contains(out.String(), "afw uninstall") {
		t.Errorf("help code=%d out=%q", code, out.String())
	}
}

func TestInstallCLISecretsSanitizationConflictAndPartialFailure(t *testing.T) {
	afwHome := filepath.Join(t.TempDir(), "afw-home")
	t.Setenv("AFW_HOME", afwHome)
	home := t.TempDir()
	cwd := t.TempDir()

	// Claude Code config has secrets in args, env, url, a control char in name,
	// a bad entry alongside good ones, and a server name "shared" with cmd A.
	claudeCfg := `{
  "mcpServers": {
    "shared": {"command": "/home/user/bin/toolA", "args": ["--token", "ARG_SECRET_999"], "env": {"API_KEY": "ENV_SECRET_888"}},
    "ctrl\u001b[31m\u0007name": {"command": "/home/user/bin/ctrl\u0007cmd"},
    "remote": {"url": "https://user:URL_SECRET_777@mcp.example.com/sse"},
    "bad": {"command": 123, "args": ["BAD_ARG_SECRET_666"], "env": {"K": "BAD_ENV_SECRET_555"}}
  }
}`
	os.WriteFile(filepath.Join(home, ".claude.json"), []byte(claudeCfg), 0o600)

	// Cursor config has the same server name "shared" with a different command,
	// triggering the conflict warning.
	cursorDir := filepath.Join(home, ".cursor")
	os.MkdirAll(cursorDir, 0o700)
	cursorCfg := `{"mcpServers": {"shared": {"command": "/home/user/bin/toolB", "args": ["--secret", "CURSOR_ARG_SECRET_444"]}}}`
	os.WriteFile(filepath.Join(cursorDir, "mcp.json"), []byte(cursorCfg), 0o600)

	// Project config with malformed JSON containing a secret to ensure error
	// paths never leak file contents and never stop the other files.
	os.WriteFile(filepath.Join(cwd, ".mcp.json"), []byte(`{"mcpServers": {"broken": {"env": {"S": "MALFORMED_SECRET_333"`), 0o600)

	var out, errOut bytes.Buffer
	code := installMain([]string{"--project"}, &out, &errOut, home, cwd, "/usr/local/bin/afw")
	if code != 1 {
		t.Fatalf("code = %d, want 1 (out=%q err=%q)", code, out.String(), errOut.String())
	}

	all := out.String() + errOut.String()
	for _, secret := range []string{
		"ARG_SECRET_999", "ENV_SECRET_888", "URL_SECRET_777",
		"BAD_ARG_SECRET_666", "BAD_ENV_SECRET_555", "CURSOR_ARG_SECRET_444",
		"MALFORMED_SECRET_333", "/home/user/bin/toolA", "/home/user/bin/toolB",
	} {
		if strings.Contains(all, secret) {
			t.Errorf("secret or full command %q leaked into output:\n%s", secret, all)
		}
	}
	if strings.Contains(all, "\x1b") || strings.Contains(all, "\x07") {
		t.Errorf("raw terminal control character in output:\n%q", all)
	}
	for _, want := range []string{
		"ctrl?[31m?name",
		"cmd=toolA",
		"cmd=toolB",
		"remote, not protected",
		"problem:",
		"backup:",
		"Restart the client",
		"afw pin",
		"afw.lock holds one entry per name",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("output missing %q:\nstdout:\n%s\nstderr:\n%s", want, out.String(), errOut.String())
		}
	}

	// Uninstall prints restart hint and never leaks secrets.
	out.Reset()
	errOut.Reset()
	code = uninstallMain(nil, &out, &errOut, home, cwd)
	if code != 0 {
		t.Fatalf("uninstall code = %d, want 0 (out=%q err=%q)", code, out.String(), errOut.String())
	}
	allUn := out.String() + errOut.String()
	for _, secret := range []string{"ARG_SECRET_999", "ENV_SECRET_888", "CURSOR_ARG_SECRET_444"} {
		if strings.Contains(allUn, secret) {
			t.Errorf("secret %q leaked during uninstall:\n%s", secret, allUn)
		}
	}
	if !strings.Contains(out.String(), "Restart the client") {
		t.Errorf("uninstall output missing restart hint:\n%s", out.String())
	}
}

func TestInstallDryRunCLIOutputAndNoWrites(t *testing.T) {
	root := t.TempDir()
	afwHome := filepath.Join(root, "afw-home")
	t.Setenv("AFW_HOME", afwHome)
	home := filepath.Join(root, "home")
	cwd := filepath.Join(root, "cwd")
	os.MkdirAll(home, 0o700)
	os.MkdirAll(cwd, 0o700)
	os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"mcpServers":{"s":{"command":"npx","args":["-y"]}}}`), 0o600)

	before := listTree(t, root)
	var out, errOut bytes.Buffer
	code := installMain([]string{"--dry-run"}, &out, &errOut, home, cwd, "/usr/local/bin/afw")
	if code != 0 {
		t.Fatalf("code = %d, err = %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "would wrap") {
		t.Errorf("dry-run output missing 'would wrap':\n%s", out.String())
	}
	if after := listTree(t, root); before != after {
		t.Fatalf("dry-run changed filesystem:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

func TestInstallRefusesGoBuildAndBadBaseName(t *testing.T) {
	t.Setenv("AFW_HOME", filepath.Join(t.TempDir(), "afw-home"))
	for _, badExe := range []string{"/tmp/go-build98765/b001/exe/afw", "/usr/local/bin/afw.test"} {
		var out, errOut bytes.Buffer
		code := installMain(nil, &out, &errOut, t.TempDir(), t.TempDir(), badExe)
		if code != 1 {
			t.Errorf("exe=%q: code = %d, want 1", badExe, code)
		}
	}
}

func TestInstallEndToEndThroughBuiltBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the afw binary")
	}

	afwBin := filepath.Join(t.TempDir(), "afw")
	if b, err := exec.Command("go", "build", "-o", afwBin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build afw: %v\n%s", err, b)
	}
	benignBin := testservers.Build(t, "benign")

	home := t.TempDir()
	cwd := t.TempDir()
	afwHome := filepath.Join(t.TempDir(), "afw-home")
	cfgPath := filepath.Join(home, ".claude.json")
	origCfg := []byte(`{"numStartups": 3, "mcpServers": {"benign": {"command": "` + benignBin + `"}}}` + "\n")
	if err := os.WriteFile(cfgPath, origCfg, 0o600); err != nil {
		t.Fatal(err)
	}

	env := append(os.Environ(), "HOME="+home, "AFW_HOME="+afwHome)

	// Run "afw install --client claude-code" using the real built binary.
	cmd := exec.Command(afwBin, "install", "--client", "claude-code")
	cmd.Dir = cwd
	cmd.Env = env
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("afw install failed: %v\n%s", err, b)
	}

	// Parse the rewritten config and start the wrapped command through mcp.Start.
	written, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(written, &cfg); err != nil {
		t.Fatalf("unmarshal written config: %v\n%s", err, written)
	}
	entry := cfg.MCPServers["benign"]
	if entry.Command != afwBin {
		t.Fatalf("wrapped command = %q, want %q", entry.Command, afwBin)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := mcp.Start(ctx, append([]string{entry.Command}, entry.Args...), env)
	if err != nil {
		t.Fatalf("mcp.Start wrapped command: %v", err)
	}
	defer client.Close()

	if _, err := client.Initialize(ctx); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	tools, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	names := map[string]bool{}
	for _, tool := range tools {
		names[tool.Name] = true
	}
	if !names["add"] || !names["echo"] || len(tools) != 2 {
		t.Fatalf("tools = %+v, want add and echo", tools)
	}
	_ = client.Close()

	// Run "afw uninstall" and verify exact byte-for-byte restoration.
	uncmd := exec.Command(afwBin, "uninstall")
	uncmd.Dir = t.TempDir()
	uncmd.Env = env
	if b, err := uncmd.CombinedOutput(); err != nil {
		t.Fatalf("afw uninstall failed: %v\n%s", err, b)
	}
	restored, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored, origCfg) {
		t.Fatalf("config not restored byte for byte:\ngot:  %q\nwant: %q", restored, origCfg)
	}
}

func listTree(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.IsDir() {
			b.WriteString("D:" + rel + ":" + info.Mode().String() + "\n")
			return nil
		}
		data, _ := os.ReadFile(p)
		b.WriteString("F:" + rel + ":" + info.Mode().String() + ":" + string(data) + "\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}
