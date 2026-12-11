package clientcfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeHome builds a home and a project directory from the fixtures. {{CWD}}
// in a fixture becomes the project directory.
func fakeHome(t *testing.T) (home, cwd string) {
	t.Helper()
	root := t.TempDir()
	home, cwd = filepath.Join(root, "home"), filepath.Join(root, "project")
	put := func(fixture, dst string) {
		b, err := os.ReadFile(filepath.Join("testdata", fixture))
		if err != nil {
			t.Fatal(err)
		}
		b = []byte(strings.ReplaceAll(string(b), "{{CWD}}", cwd))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("claude.json", filepath.Join(home, ".claude.json"))
	put("desktop.json", desktopPath(home, "darwin"))
	put("desktop.json", desktopPath(home, "linux"))
	put("cursor-user.json", filepath.Join(home, ".cursor", "mcp.json"))
	put("cursor-project.json", filepath.Join(cwd, ".cursor", "mcp.json"))
	put("mcp.json", filepath.Join(cwd, ".mcp.json"))
	return home, cwd
}

func byName(ss []Server) map[string]Server {
	m := map[string]Server{}
	for _, s := range ss {
		m[s.Name] = s
	}
	return m
}

func TestFind(t *testing.T) {
	home, cwd := fakeHome(t)
	ss, err := Find(home, cwd)
	if err != nil {
		t.Fatal(err)
	}
	m := byName(ss)

	tests := []struct {
		name   string
		client string
		scope  string
		remote bool
		cmd    string
		wrap   bool
	}{
		{"everything", ClaudeCode, ScopeUser, false, "npx", false},
		{"wrapped", ClaudeCode, ScopeUser, false, "node", true},
		{"docs", ClaudeCode, ScopeUser, true, "", false},
		{"here", ClaudeCode, ScopeUser, false, "/home/user/bin/here", false},
		{"proj", ClaudeCode, ScopeProject, false, "/home/user/bin/proj", false},
		{"files", ClaudeDesktop, ScopeUser, false, "/home/user/bin/files", false},
		{"events", ClaudeDesktop, ScopeUser, true, "", false},
		{"notes", Cursor, ScopeUser, false, "python3", false},
		{"cursor-local", Cursor, ScopeProject, false, "/home/user/bin/cursor-local", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, ok := m[tt.name]
			if !ok {
				t.Fatalf("%s not found", tt.name)
			}
			if s.Client != tt.client || s.Scope != tt.scope || s.Remote != tt.remote ||
				s.Command != tt.cmd || s.Wrapped != tt.wrap {
				t.Errorf("got %+v", s)
			}
		})
	}
	if _, ok := m["elsewhere"]; ok {
		t.Error("entry of a project that is not cwd was returned")
	}
	if w := m["wrapped"]; len(w.Args) != 3 || w.Args[0] != "/home/user/srv.js" {
		t.Errorf("wrapped args = %v", w.Args)
	}
	if m["docs"].URL != "https://mcp.example.com/mcp" {
		t.Errorf("url = %q", m["docs"].URL)
	}
	if m["everything"].Env["API_TOKEN"] == "" {
		t.Error("env not read")
	}
}

func TestFindSorted(t *testing.T) {
	home, cwd := fakeHome(t)
	ss, _ := Find(home, cwd)
	for i := 1; i < len(ss); i++ {
		a, b := ss[i-1], ss[i]
		k := func(s Server) string { return s.Client + "\x00" + s.ConfigPath + "\x00" + s.Name }
		if k(a) > k(b) {
			t.Errorf("%s before %s", k(a), k(b))
		}
	}
}

func TestFindMissingFiles(t *testing.T) {
	ss, err := Find(t.TempDir(), t.TempDir())
	if err != nil || len(ss) != 0 {
		t.Errorf("got %v, %v", ss, err)
	}
}

func TestFindMalformedKeepsOthers(t *testing.T) {
	home, cwd := fakeHome(t)
	bad, err := os.ReadFile("testdata/malformed.json")
	if err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(home, ".cursor", "mcp.json")
	if err := os.WriteFile(badPath, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	ss, err := Find(home, cwd)
	if err == nil || !strings.Contains(err.Error(), badPath) {
		t.Fatalf("error %v does not name %s", err, badPath)
	}
	m := byName(ss)
	if _, ok := m["everything"]; !ok {
		t.Error("claude-code servers lost")
	}
	if _, ok := m["notes"]; ok {
		t.Error("server from malformed file returned")
	}
}

func TestFindBadEntryKeepsSiblings(t *testing.T) {
	home, cwd := fakeHome(t)
	p := filepath.Join(cwd, ".mcp.json")
	os.WriteFile(p, []byte(`{"mcpServers":{"bad":{"command":5},"ok":{"command":"x"}}}`), 0o600)
	ss, err := Find(home, cwd)
	if err == nil || !strings.Contains(err.Error(), p) {
		t.Errorf("error %v", err)
	}
	if _, ok := byName(ss)["ok"]; !ok {
		t.Error("sibling entry lost")
	}
}

func TestFindSizeCap(t *testing.T) {
	home, cwd := fakeHome(t)
	big := make([]byte, maxConfigSize+10)
	copy(big, `{"mcpServers":{}}`)
	os.WriteFile(filepath.Join(cwd, ".mcp.json"), big, 0o600)
	if _, err := Find(home, cwd); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("error %v", err)
	}
}

func TestDesktopPath(t *testing.T) {
	tests := []struct{ goos, want string }{
		{"darwin", "/home/user/Library/Application Support/Claude/claude_desktop_config.json"},
		{"linux", "/home/user/.config/Claude/claude_desktop_config.json"},
	}
	for _, tt := range tests {
		if got := desktopPath("/home/user", tt.goos); got != tt.want {
			t.Errorf("%s: %s", tt.goos, got)
		}
	}
}

func TestUnwrap(t *testing.T) {
	tests := []struct {
		name string
		in   Server
		want Server
	}{
		{"wrapped", Server{Command: "afw", Args: []string{"proxy", "--name", "x", "--", "a", "b"}},
			Server{Command: "a", Args: []string{"b"}, Wrapped: true}},
		{"not afw", Server{Command: "node", Args: []string{"proxy", "--", "a"}},
			Server{Command: "node", Args: []string{"proxy", "--", "a"}}},
		{"afw other command", Server{Command: "afw", Args: []string{"scan"}},
			Server{Command: "afw", Args: []string{"scan"}}},
		{"no inner command", Server{Command: "afw", Args: []string{"proxy", "--"}},
			Server{Command: "afw", Args: []string{"proxy", "--"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := tt.in
			unwrap(&s)
			if s.Command != tt.want.Command || s.Wrapped != tt.want.Wrapped ||
				strings.Join(s.Args, " ") != strings.Join(tt.want.Args, " ") {
				t.Errorf("got %+v", s)
			}
		})
	}
}
