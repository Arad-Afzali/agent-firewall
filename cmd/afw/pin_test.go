package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/pin"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
)

func TestPinAdhocWritesAndDiffs(t *testing.T) {
	bin := testservers.Build(t, "benign")
	lock := filepath.Join(t.TempDir(), "afw.lock")
	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := pinMain(args, &out, &errOut, t.TempDir(), t.TempDir(), func() (string, error) { return lock, nil }, 10*time.Second)
		return code, out.String(), errOut.String()
	}

	code, out, errOut := run("--name", "bn", "--", bin)
	if code != 0 || !strings.Contains(out, "bn: pinned 2 tools") {
		t.Fatalf("code %d out %q err %q", code, out, errOut)
	}
	f, err := pin.Load(lock)
	if err != nil {
		t.Fatal(err)
	}
	e := f.Servers["bn"]
	if e == nil || e.Tools["add"] == "" || e.Tools["echo"] == "" || len(e.Tools) != 2 ||
		e.CommandSHA256 != pin.CommandHash([]string{bin}) {
		t.Fatalf("entry = %+v", e)
	}
	if _, err := time.Parse(time.RFC3339, e.PinnedAt); err != nil || !strings.HasSuffix(e.PinnedAt, "Z") {
		t.Errorf("pinned_at = %q", e.PinnedAt)
	}

	// A stale entry shows what changed.
	pin.Update(lock, func(f *pin.File) error {
		f.Servers["bn"] = &pin.Server{CommandSHA256: "sha256:old", Tools: map[string]string{"add": "sha256:old", "gone": "x"}}
		return nil
	})
	code, out, _ = run("--name", "bn", "--", bin)
	for _, want := range []string{"command changed", "changed: add", "added: echo", "removed: gone"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("code %d, output lacks %q:\n%s", code, want, out)
		}
	}
}

func TestPinUsageErrors(t *testing.T) {
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"--", "true"}, "--name is required"},
		{[]string{"--name", "x", "--"}, "no command"},
		{[]string{"stray"}, "unexpected argument"},
		{[]string{"--client", "nope"}, "unknown --client"},
	}
	for _, tt := range tests {
		var out, errOut bytes.Buffer
		code := pinMain(tt.args, &out, &errOut, t.TempDir(), t.TempDir(), func() (string, error) { t.Error("lock resolved"); return "", nil }, time.Second)
		if code != 2 || !strings.Contains(errOut.String(), tt.want) {
			t.Errorf("%v: code %d, stderr %q", tt.args, code, errOut.String())
		}
	}
}

func TestPinNameNotFound(t *testing.T) {
	var out, errOut bytes.Buffer
	code := pinMain([]string{"--name", "ghost"}, &out, &errOut, t.TempDir(), t.TempDir(), func() (string, error) { return "", nil }, time.Second)
	if code != 1 || !strings.Contains(errOut.String(), "no server named") {
		t.Errorf("code %d, stderr %q", code, errOut.String())
	}
}

func TestPinLeavesCorruptLockAlone(t *testing.T) {
	bin := testservers.Build(t, "benign")
	lock := filepath.Join(t.TempDir(), "afw.lock")
	os.WriteFile(lock, []byte("garbage"), 0o600)
	var out, errOut bytes.Buffer
	code := pinMain([]string{"--name", "bn", "--", bin}, &out, &errOut, t.TempDir(), t.TempDir(), func() (string, error) { return lock, nil }, 10*time.Second)
	if got, _ := os.ReadFile(lock); code != 1 || string(got) != "garbage" {
		t.Errorf("code %d, lock %q, stderr %q", code, got, errOut.String())
	}
}

func TestPinBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	afw := filepath.Join(t.TempDir(), "afw")
	if b, err := exec.Command("go", "build", "-o", afw, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	bin := testservers.Build(t, "benign")
	home := t.TempDir()
	cmd := exec.Command(afw, "pin", "--name", "benign", "--", bin)
	cmd.Env = append(os.Environ(), "AFW_HOME="+home)
	if b, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(b), "pinned 2 tools") {
		t.Fatalf("%v\n%s", err, b)
	}
	f, err := pin.Load(filepath.Join(home, "config", "afw.lock"))
	if err != nil {
		t.Fatal(err)
	}
	e := f.Servers["benign"]
	if e == nil || e.Tools["add"] == "" || e.Tools["echo"] == "" {
		t.Errorf("entry = %+v", e)
	}
}
