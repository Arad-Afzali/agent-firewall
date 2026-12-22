package flow

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestSessionSubprocessHelper runs inside child processes spawned by
// TestCleanStale and TestFileStoreConcurrentProcesses.
func TestSessionSubprocessHelper(t *testing.T) {
	switch os.Getenv("AFW_TEST_SESSION_HELPER") {
	case "", "exit":
		return
	case "mark":
		st := mustNewSessionStore(t, os.Getenv("AFW_TEST_SESSION_DIR"), os.Getenv("AFW_TEST_SESSION_KEY"))
		ev := Event{
			Server: os.Getenv("AFW_TEST_SESSION_SERVER"),
			Tool:   os.Getenv("AFW_TEST_SESSION_TOOL"),
			Rule:   os.Getenv("AFW_TEST_SESSION_RULE"),
		}
		if _, err := st.Mark(context.Background(), Label(os.Getenv("AFW_TEST_SESSION_LABEL")), ev); err != nil {
			t.Fatalf("Mark: %v", err)
		}
	default:
		t.Fatalf("unknown helper mode %q", os.Getenv("AFW_TEST_SESSION_HELPER"))
	}
}

func TestSessionKey(t *testing.T) {
	ppidKey := "pid-" + strconv.Itoa(os.Getppid())

	tests := []struct {
		name    string
		env     string
		setEnv  bool
		want    string
		wantErr bool
	}{
		{name: "unset uses ppid", setEnv: false, want: ppidKey},
		{name: "empty uses ppid", setEnv: true, env: "", want: ppidKey},
		{name: "numeric gets s- prefix", setEnv: true, env: "12345", want: "s-12345"},
		{name: "allowed punctuation", setEnv: true, env: "Alpha_09.test-1", want: "s-Alpha_09.test-1"},
		{name: "max length 64", setEnv: true, env: strings.Repeat("a", 64), want: "s-" + strings.Repeat("a", 64)},
		{name: "length 65 rejected", setEnv: true, env: strings.Repeat("a", 65), wantErr: true},
		{name: "slash rejected", setEnv: true, env: "a/b", wantErr: true},
		{name: "parent traversal rejected", setEnv: true, env: "../escape", wantErr: true},
		{name: "backslash rejected", setEnv: true, env: `a\b`, wantErr: true},
		{name: "space rejected", setEnv: true, env: "a b", wantErr: true},
		{name: "colon rejected", setEnv: true, env: "a:b", wantErr: true},
		{name: "newline rejected", setEnv: true, env: "a\nb", wantErr: true},
		{name: "non-ascii rejected", setEnv: true, env: "café", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.setEnv {
				t.Setenv("AFW_SESSION", tc.env)
			} else {
				// t.Setenv restores the prior value even when we unset it below.
				t.Setenv("AFW_SESSION", "")
				if err := os.Unsetenv("AFW_SESSION"); err != nil {
					t.Fatal(err)
				}
			}
			got, err := SessionKey()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("SessionKey() = %q, nil; want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("SessionKey() error = %v", err)
			}
			if got != tc.want {
				t.Errorf("SessionKey() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSessionsDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("AFW_HOME", home)

	dir, err := SessionsDir()
	if err != nil {
		t.Fatalf("SessionsDir() error = %v", err)
	}
	want := filepath.Join(home, "state", "sessions")
	if dir != want {
		t.Fatalf("SessionsDir() = %q, want %q", dir, want)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat(%q): %v", dir, err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %v, want drwx------", info.Mode())
	}

	// Loosen permissions and verify SessionsDir forces them back to 0700.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := SessionsDir(); err != nil {
		t.Fatalf("second SessionsDir() error = %v", err)
	}
	info, err = os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Errorf("dir mode after chmod = %v, want 0700", info.Mode().Perm())
	}
}

func TestNewFileStoreValidation(t *testing.T) {
	dir := t.TempDir()

	tests := []struct {
		name    string
		dir     string
		key     string
		wantErr bool
	}{
		{name: "valid s- key", dir: dir, key: "s-abc_1.2-Z"},
		{name: "valid s- max length", dir: dir, key: "s-" + strings.Repeat("x", 64)},
		{name: "valid pid- key", dir: dir, key: "pid-12345"},
		{name: "empty dir", dir: "", key: "s-abc", wantErr: true},
		{name: "empty key", dir: dir, key: "", wantErr: true},
		{name: "missing prefix", dir: dir, key: "12345", wantErr: true},
		{name: "unknown prefix", dir: dir, key: "x-12345", wantErr: true},
		{name: "empty after s-", dir: dir, key: "s-", wantErr: true},
		{name: "empty after pid-", dir: dir, key: "pid-", wantErr: true},
		{name: "s- too long", dir: dir, key: "s-" + strings.Repeat("x", 65), wantErr: true},
		{name: "s- traversal", dir: dir, key: "s-../evil", wantErr: true},
		{name: "pid- slash", dir: dir, key: "pid-1/2", wantErr: true},
		{name: "s- space", dir: dir, key: "s-a b", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, err := NewFileStore(tc.dir, tc.key)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NewFileStore(%q, %q) = %v, nil; want error", tc.dir, tc.key, st)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewFileStore(%q, %q) error = %v", tc.dir, tc.key, err)
			}
			if st == nil {
				t.Fatal("NewFileStore returned nil store")
			}
		})
	}
}

func TestCleanStale(t *testing.T) {
	deadPID := spawnAndWaitSessionPID(t)
	selfPID := os.Getpid()

	dir := t.TempDir()
	deadFile := "pid-" + strconv.Itoa(deadPID) + ".json"
	selfFile := "pid-" + strconv.Itoa(selfPID) + ".json"
	initFile := "pid-1.json"
	explicitFile := "s-" + strconv.Itoa(deadPID) + ".json"

	keepFiles := []string{
		selfFile,
		initFile,
		explicitFile,
		"pid-.json",
		"pid-0.json",
		"pid--1.json",
		"pid-abc.json",
		"pid-0123.json",
		"pid-999999999999999.json",
		"unrelated.json",
		"pid-" + strconv.Itoa(deadPID) + ".txt",
	}

	writeSessionTestFile(t, filepath.Join(dir, deadFile), `{"tainted":true}`)
	for _, name := range keepFiles {
		writeSessionTestFile(t, filepath.Join(dir, name), `{"tainted":false}`)
	}

	if err := CleanStale(dir); err != nil {
		t.Fatalf("CleanStale() error = %v", err)
	}

	if _, err := os.Stat(filepath.Join(dir, deadFile)); !os.IsNotExist(err) {
		t.Errorf("dead session file %s still exists (err=%v)", deadFile, err)
	}
	for _, name := range keepFiles {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("expected %s to remain: %v", name, err)
		}
	}

	// Directory named like a dead PID session file must not be removed.
	dirCase := t.TempDir()
	if err := os.Mkdir(filepath.Join(dirCase, deadFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CleanStale(dirCase); err != nil {
		t.Fatalf("CleanStale(dirCase) error = %v", err)
	}
	if info, err := os.Stat(filepath.Join(dirCase, deadFile)); err != nil || !info.IsDir() {
		t.Errorf("directory %s was touched: info=%v err=%v", deadFile, info, err)
	}

	// Symlink named like a dead PID session file must never touch its target.
	linkCase := t.TempDir()
	targetDir := t.TempDir()
	targetPath := filepath.Join(targetDir, "keep.txt")
	writeSessionTestFile(t, targetPath, "do not delete")
	if err := os.Symlink(targetPath, filepath.Join(linkCase, deadFile)); err != nil {
		t.Fatal(err)
	}
	if err := CleanStale(linkCase); err != nil {
		t.Fatalf("CleanStale(linkCase) error = %v", err)
	}
	if got, err := os.ReadFile(targetPath); err != nil || string(got) != "do not delete" {
		t.Errorf("symlink target was touched: content=%q err=%v", got, err)
	}
}

func TestCleanStaleMissingAndNotDir(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if err := CleanStale(missing); err != nil {
		t.Fatalf("CleanStale(missing) error = %v", err)
	}

	filePath := filepath.Join(t.TempDir(), "not-a-dir")
	writeSessionTestFile(t, filePath, "x")
	if err := CleanStale(filePath); err == nil {
		t.Errorf("CleanStale(file) = nil, want error")
	}
	if err := CleanStale(""); err == nil {
		t.Errorf("CleanStale(\"\") = nil, want error")
	}
}

func spawnAndWaitSessionPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestSessionSubprocessHelper$")
	cmd.Env = append(os.Environ(), "AFW_TEST_SESSION_HELPER=exit")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child process: %v", err)
	}
	pid := cmd.Process.Pid
	if err := cmd.Wait(); err != nil {
		t.Fatalf("wait child process: %v", err)
	}
	return pid
}

func mustNewSessionStore(t *testing.T, dir, key string) *FileStore {
	t.Helper()
	st, err := NewFileStore(dir, key)
	if err != nil {
		t.Fatalf("NewFileStore(%q, %q): %v", dir, key, err)
	}
	return st
}

func writeSessionTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func verifyConcurrentSessionResult(t *testing.T, dir, key, prefix string, workers int) {
	t.Helper()
	st, err := mustNewSessionStore(t, dir, key).Load(context.Background())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	wantPerFlag := workers / 2
	if !st.Tainted || !st.Private || len(st.TaintedBy) != wantPerFlag || len(st.PrivateBy) != wantPerFlag {
		t.Fatalf("state = (tainted:%v/%d, private:%v/%d)", st.Tainted, len(st.TaintedBy), st.Private, len(st.PrivateBy))
	}
	seenTainted, seenPrivate := make(map[string]bool, wantPerFlag), make(map[string]bool, wantPerFlag)
	for _, ev := range st.TaintedBy {
		seenTainted[ev.Tool] = true
	}
	for _, ev := range st.PrivateBy {
		seenPrivate[ev.Tool] = true
	}
	for i := 0; i < workers; i++ {
		tool := fmt.Sprintf("%s%02d", prefix, i)
		if (i%2 == 0 && !seenTainted[tool]) || (i%2 == 1 && !seenPrivate[tool]) {
			t.Errorf("missing event %s", tool)
		}
	}
}
