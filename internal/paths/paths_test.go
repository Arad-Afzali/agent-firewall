package paths

import (
	"os"
	"path/filepath"
	"testing"
)

func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"AFW_HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR"} {
		t.Setenv(k, "")
	}
}

func TestDirs(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string // values may use {t} for the temp dir
		fn   func() (string, error)
		want string // relative to the temp dir
	}{
		{"afw home config", map[string]string{"AFW_HOME": "{t}/h"}, ConfigDir, "h/config"},
		{"afw home state", map[string]string{"AFW_HOME": "{t}/h"}, StateDir, "h/state"},
		{"afw home run", map[string]string{"AFW_HOME": "{t}/h", "XDG_RUNTIME_DIR": "{t}/x"}, RuntimeDir, "h/run"},
		{"afw home beats xdg", map[string]string{"AFW_HOME": "{t}/h", "XDG_CONFIG_HOME": "{t}/x"}, ConfigDir, "h/config"},
		{"xdg config", map[string]string{"XDG_CONFIG_HOME": "{t}/c"}, ConfigDir, "c/afw"},
		{"xdg state", map[string]string{"XDG_STATE_HOME": "{t}/s"}, StateDir, "s/afw"},
		{"xdg runtime", map[string]string{"XDG_RUNTIME_DIR": "{t}/r"}, RuntimeDir, "r/afw"},
		{"runtime falls back to state", map[string]string{"XDG_STATE_HOME": "{t}/s"}, RuntimeDir, "s/afw"},
		{"home default config", map[string]string{"HOME": "{t}/home"}, ConfigDir, "home/.config/afw"},
		{"home default state", map[string]string{"HOME": "{t}/home"}, StateDir, "home/.local/state/afw"},
		{"relative xdg ignored", map[string]string{"HOME": "{t}/home", "XDG_CONFIG_HOME": "rel/dir"}, ConfigDir, "home/.config/afw"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearEnv(t)
			root := t.TempDir()
			for k, v := range tc.env {
				t.Setenv(k, replaceT(v, root))
			}
			got, err := tc.fn()
			if err != nil {
				t.Fatal(err)
			}
			want := filepath.Join(root, tc.want)
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
			fi, err := os.Stat(got)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o700 {
				t.Fatalf("mode %v, want 0700", fi.Mode().Perm())
			}
		})
	}
}

func replaceT(s, root string) string {
	const tok = "{t}"
	if len(s) >= len(tok) && s[:len(tok)] == tok {
		return root + s[len(tok):]
	}
	return s
}

func TestDirExistingLooseModeTightened(t *testing.T) {
	clearEnv(t)
	root := t.TempDir()
	dir := filepath.Join(root, "config")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AFW_HOME", root)
	if _, err := ConfigDir(); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(dir)
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v, want 0700", fi.Mode().Perm())
	}
}

func TestDirError(t *testing.T) {
	clearEnv(t)
	root := t.TempDir()
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AFW_HOME", file) // a file where a directory is needed
	if _, err := StateDir(); err == nil {
		t.Fatal("want error, got nil")
	}
}

func TestStateDirPathDoesNotCreate(t *testing.T) {
	clearEnv(t)
	root := t.TempDir()
	t.Setenv("AFW_HOME", filepath.Join(root, "fresh"))
	got, err := StateDirPath()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(root, "fresh", "state")
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if _, err := os.Stat(filepath.Join(root, "fresh")); !os.IsNotExist(err) {
		t.Fatalf("StateDirPath created directory: %v", err)
	}
}
