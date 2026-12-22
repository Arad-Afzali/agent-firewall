package flow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Arad-Afzali/agent-firewall/internal/paths"
)

func TestFileStoreBasicAndLabels(t *testing.T) {
	dir, key := t.TempDir(), "s-basic"
	path := filepath.Join(dir, key+".json")
	store := mustNewSessionStore(t, dir, key)
	ctx := context.Background()

	st, err := store.Load(ctx)
	if err != nil || st.Tainted || st.Private || len(st.TaintedBy) != 0 || len(st.PrivateBy) != 0 {
		t.Fatalf("Load missing = %+v, %v; want empty state", st, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("Load created file for missing session")
	}

	for _, bad := range []Label{SinkEgress, "", "source:other"} {
		if _, err := store.Mark(ctx, bad, Event{Server: "s", Tool: "t"}); err == nil {
			t.Errorf("Mark(%q) = nil, want error", bad)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("invalid Mark created session file")
	}

	st, err = store.Mark(ctx, SourceUntrusted, Event{Server: "github", Tool: "get_issue"})
	if err != nil || !st.Tainted || st.Private || len(st.TaintedBy) != 1 {
		t.Fatalf("Mark SourceUntrusted = %+v, %v", st, err)
	}
	if st.TaintedBy[0].Time.IsZero() || st.TaintedBy[0].Time.Location() != time.UTC {
		t.Errorf("Time = %v, want non-zero UTC", st.TaintedBy[0].Time)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, err = %v; want 0600", info, err)
	}

	fixed := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	st, err = store.Mark(ctx, DataPrivate, Event{Time: fixed, Server: "fs", Tool: "read_file"})
	if err != nil || !st.Tainted || !st.Private || len(st.PrivateBy) != 1 || !st.PrivateBy[0].Time.Equal(fixed) {
		t.Fatalf("Mark DataPrivate = %+v, %v", st, err)
	}
}

func TestFileStoreDedupCapNoOpWriteAndUTF8Trim(t *testing.T) {
	dir, key := t.TempDir(), "s-dedup"
	path := filepath.Join(dir, key+".json")
	store := mustNewSessionStore(t, dir, key)
	ctx := context.Background()
	oldTime := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)

	ev := Event{Server: "github", Tool: "get_issue", Rule: "AFW-D001"}
	if _, err := store.Mark(ctx, SourceUntrusted, ev); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	st, err := store.Mark(ctx, SourceUntrusted, ev)
	if err != nil || len(st.TaintedBy) != 1 {
		t.Fatalf("duplicate Mark = %+v, %v", st, err)
	}
	if info, err := os.Stat(path); err != nil || !info.ModTime().Equal(oldTime) {
		t.Errorf("duplicate Mark rewrote file: modTime=%v want %v", info.ModTime(), oldTime)
	}

	// Same event on the other flag or with a different rule is kept separately.
	if st, err = store.Mark(ctx, DataPrivate, ev); err != nil || len(st.PrivateBy) != 1 {
		t.Fatalf("other flag Mark = %+v, %v", st, err)
	}
	if st, err = store.Mark(ctx, SourceUntrusted, Event{Server: "github", Tool: "get_issue", Rule: "AFW-D002"}); err != nil || len(st.TaintedBy) != 2 {
		t.Fatalf("different rule Mark = %+v, %v", st, err)
	}

	// Cut Server, Tool and Rule at 200 bytes without splitting UTF-8 runes.
	fourByte := strings.Repeat("🔥", 60)
	exact200 := strings.Repeat("b", 200)
	st, err = store.Mark(ctx, DataPrivate, Event{
		Server: strings.Repeat("a", 199) + "€extra",
		Tool:   fourByte,
		Rule:   exact200 + "overflow",
	})
	if err != nil {
		t.Fatal(err)
	}
	got := st.PrivateBy[len(st.PrivateBy)-1]
	if len(got.Server) != 199 || !utf8.ValidString(got.Server) || len(got.Tool) != 200 || !utf8.ValidString(got.Tool) || got.Rule != exact200 {
		t.Errorf("trimmed event = (%dB, %dB, %dB)", len(got.Server), len(got.Tool), len(got.Rule))
	}
	prev := len(st.PrivateBy)
	st, err = store.Mark(ctx, DataPrivate, Event{
		Server: strings.Repeat("a", 199) + "€other",
		Tool:   fourByte + "x",
		Rule:   exact200 + "other",
	})
	if err != nil || len(st.PrivateBy) != prev {
		t.Errorf("post-trim duplicate: len=%d want %d (err=%v)", len(st.PrivateBy), prev, err)
	}

	// Cap at 100 events per flag, oldest first, with no write once full.
	capStore := mustNewSessionStore(t, dir, "s-cap")
	capPath := filepath.Join(dir, "s-cap.json")
	for i := 0; i < 100; i++ {
		if _, err := capStore.Mark(ctx, SourceUntrusted, Event{Server: "srv", Tool: fmt.Sprintf("tool-%03d", i)}); err != nil {
			t.Fatalf("Mark %d: %v", i, err)
		}
	}
	if err := os.Chtimes(capPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	for i := 100; i < 105; i++ {
		if st, err = capStore.Mark(ctx, SourceUntrusted, Event{Server: "srv", Tool: fmt.Sprintf("tool-%03d", i)}); err != nil {
			t.Fatalf("Mark %d: %v", i, err)
		}
	}
	if len(st.TaintedBy) != 100 || st.TaintedBy[0].Tool != "tool-000" || st.TaintedBy[99].Tool != "tool-099" {
		t.Fatalf("capped events = len %d [%s..%s]", len(st.TaintedBy), st.TaintedBy[0].Tool, st.TaintedBy[len(st.TaintedBy)-1].Tool)
	}
	if info, err := os.Stat(capPath); err != nil || !info.ModTime().Equal(oldTime) {
		t.Errorf("Mark past cap rewrote file: modTime=%v want %v", info.ModTime(), oldTime)
	}
}

// validSession is a file the store could have written.
const validSession = `{"tainted":true,"private":false,"tainted_by":[{"time":"2026-01-01T00:00:00Z","server":"s","tool":"t"}]}`

func TestFileStoreCorruptFiles(t *testing.T) {
	oversize := append([]byte(validSession), bytes.Repeat([]byte(" "), maxSessionBytes)...)
	tests := []struct {
		name    string
		content []byte
	}{
		{"empty", []byte("")},
		{"whitespace", []byte(" \n\t ")},
		{"over 1 MiB", oversize},
		{"truncated json", []byte(validSession[:len(validSession)-1])},
		{"null json", []byte(`null`)},
		{"array json", []byte(`[]`)},
		{"trailing object", []byte(validSession + `{}`)},
		{"trailing garbage", []byte(validSession + ` junk`)},
		{"unknown field", []byte(`{"extra":1,` + validSession[1:])},
		{"tainted_by on false", []byte(`{"tainted":false,"tainted_by":[{"server":"s","tool":"t"}]}`)},
		{"private_by on false", []byte(`{"private":false,"private_by":[{"server":"s","tool":"t"}]}`)},
		{"no flag at all", []byte(`{}`)},
		{"both flags false", []byte(`{"tainted":false,"private":false}`)},
		{"flag without a cause", []byte(`{"tainted":true,"private":false}`)},
	}
	ctx := context.Background()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir, key := t.TempDir(), "s-corrupt"
			path := filepath.Join(dir, key+".json")
			if err := os.WriteFile(path, tc.content, 0o600); err != nil {
				t.Fatal(err)
			}
			store := mustNewSessionStore(t, dir, key)
			if _, err := store.Load(ctx); err == nil {
				t.Errorf("Load succeeded on %s", tc.name)
			}
			if _, err := store.Mark(ctx, SourceUntrusted, Event{Server: "s", Tool: "t"}); err == nil {
				t.Errorf("Mark succeeded on %s", tc.name)
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, tc.content) {
				t.Errorf("Mark modified corrupt file (err=%v)", err)
			}
			// Mark failed, but the store must not forget what it was told.
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if st, err := store.Load(ctx); err != nil || !st.Tainted {
				t.Errorf("flag lost after a failed Mark: %+v, %v", st, err)
			}
		})
	}

	unreadable := []struct {
		name  string
		setup func(t *testing.T, path string)
	}{
		{"directory at path", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"unreadable file", func(t *testing.T, path string) {
			if os.Geteuid() == 0 {
				t.Skip("chmod 0000 does not block root reads")
			}
			if err := os.WriteFile(path, []byte(validSession), 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(path, 0o600) })
		}},
	}
	for _, tc := range unreadable {
		t.Run(tc.name, func(t *testing.T) {
			dir, key := t.TempDir(), "s-bad"
			tc.setup(t, filepath.Join(dir, key+".json"))
			store := mustNewSessionStore(t, dir, key)
			if _, err := store.Load(ctx); err == nil {
				t.Errorf("Load succeeded on %s", tc.name)
			}
			if _, err := store.Mark(ctx, SourceUntrusted, Event{Server: "s", Tool: "t"}); err == nil {
				t.Errorf("Mark succeeded on %s", tc.name)
			}
		})
	}
}

func TestFileStoreMemoryHighWaterMarkAndIsolation(t *testing.T) {
	dir, key := t.TempDir(), "s-hwm"
	path := filepath.Join(dir, key+".json")
	store := mustNewSessionStore(t, dir, key)
	ctx := context.Background()

	st, err := store.Mark(ctx, SourceUntrusted, Event{Server: "github", Tool: "get_issue", Rule: "AFW-D001"})
	if err != nil {
		t.Fatal(err)
	}
	st.TaintedBy[0].Tool = "mutated"

	// Deleting the file: Load still returns raised state and rewrites the file.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load(ctx)
	if err != nil || !loaded.Tainted || len(loaded.TaintedBy) != 1 || loaded.TaintedBy[0].Tool != "get_issue" {
		t.Fatalf("Load after delete = %+v, %v", loaded, err)
	}
	loaded.TaintedBy[0].Server = "mutated-again"
	onDisk, err := mustNewSessionStore(t, dir, key).Load(ctx)
	if err != nil || !onDisk.Tainted || len(onDisk.TaintedBy) != 1 || onDisk.TaintedBy[0].Server != "github" {
		t.Fatalf("rewritten file = %+v, %v", onDisk, err)
	}

	// An older version of the file, from before the flag went up.
	const olderSession = `{"tainted":false,"private":true,"private_by":[{"time":"2026-01-01T00:00:00Z","server":"fs","tool":"read_file"}]}`
	// Rolling back the file: Load and Mark both return and rewrite raised flags.
	writeSessionTestFile(t, path, olderSession)
	if loaded, err = store.Load(ctx); err != nil || !loaded.Tainted || len(loaded.TaintedBy) != 1 {
		t.Fatalf("Load after rollback = %+v, %v", loaded, err)
	}
	if onDisk, err = mustNewSessionStore(t, dir, key).Load(ctx); err != nil || !onDisk.Tainted {
		t.Fatalf("disk after Load rollback repair = %+v, %v", onDisk, err)
	}
	writeSessionTestFile(t, path, olderSession)
	st, err = store.Mark(ctx, DataPrivate, Event{Server: "fs", Tool: "read_file"})
	if err != nil || !st.Tainted || !st.Private || len(st.TaintedBy) != 1 || len(st.PrivateBy) != 1 {
		t.Fatalf("Mark after rollback = %+v, %v", st, err)
	}
	if onDisk, err = mustNewSessionStore(t, dir, key).Load(ctx); err != nil || !onDisk.Tainted || !onDisk.Private {
		t.Fatalf("disk after Mark rollback = %+v, %v", onDisk, err)
	}
}

func TestFileStoreWriteFailureStaysStrict(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0500 does not block root writes")
	}
	ctx := context.Background()
	cases := []struct {
		name      string
		primeLock bool
	}{
		{"lock fails in read-only dir", false},
		{"atomic write fails after lock succeeds", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			store := mustNewSessionStore(t, dir, "s-ro")
			if tc.primeLock {
				if _, err := store.Mark(ctx, SourceUntrusted, Event{Server: "gh", Tool: "issue"}); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(dir, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(dir, 0o700) })
			if _, err := store.Mark(ctx, DataPrivate, Event{Server: "fs", Tool: "read_file"}); err == nil {
				t.Fatal("Mark succeeded in read-only dir")
			}
			// The other proxies cannot see the flag, so Load must not say all is well.
			if st, err := store.Load(ctx); err == nil {
				t.Fatalf("Load hid that the file is behind: %+v", st)
			}
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Load(ctx); err != nil {
				t.Fatal(err)
			}
			st, err := mustNewSessionStore(t, dir, "s-ro").Load(ctx)
			if err != nil || !st.Private || len(st.PrivateBy) != 1 || st.Tainted != tc.primeLock {
				t.Fatalf("flag never reached the file: %+v, %v", st, err)
			}
		})
	}
}

func TestFileStoreContextCancelled(t *testing.T) {
	dir := t.TempDir()
	store := mustNewSessionStore(t, dir, "s-ctx")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.Load(canceled); !errors.Is(err, context.Canceled) {
		t.Errorf("Load(canceled) err = %v, want context.Canceled", err)
	}
	if _, err := store.Mark(canceled, SourceUntrusted, Event{Server: "s", Tool: "t"}); !errors.Is(err, context.Canceled) {
		t.Errorf("Mark(canceled) err = %v, want context.Canceled", err)
	}
	unlock, err := paths.Lock(filepath.Join(dir, ".sessions"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancelWait := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := store.Mark(ctx, SourceUntrusted, Event{Server: "s", Tool: "blocked"})
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancelWait()
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("Mark cancelled while locked: err = %v, want context.Canceled", err)
	}
	// The tool did return its data, so a cancelled Mark still counts.
	if st, err := store.Load(context.Background()); err != nil || !st.Tainted || len(st.TaintedBy) != 2 {
		t.Errorf("cancelled Mark was forgotten: %+v, %v", st, err)
	}
}

func TestFileStoreConcurrentGoroutines(t *testing.T) {
	const workers = 20
	dir, key := t.TempDir(), "s-goroutines"
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			store, err := NewFileStore(dir, key)
			if err != nil {
				errs <- err
				return
			}
			label := SourceUntrusted
			if i%2 == 1 {
				label = DataPrivate
			}
			<-start
			_, err = store.Mark(context.Background(), label, Event{Server: "srv", Tool: fmt.Sprintf("goroutine-tool-%02d", i)})
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("goroutine Mark error: %v", err)
		}
	}
	verifyConcurrentSessionResult(t, dir, key, "goroutine-tool-", workers)
}

func TestFileStoreConcurrentProcesses(t *testing.T) {
	const workers = 20
	dir, key := t.TempDir(), "s-processes"
	cmds := make([]*exec.Cmd, workers)
	outputs := make([]bytes.Buffer, workers)
	for i := 0; i < workers; i++ {
		label := SourceUntrusted
		if i%2 == 1 {
			label = DataPrivate
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestSessionSubprocessHelper$")
		cmd.Env = append(os.Environ(),
			"AFW_TEST_SESSION_HELPER=mark",
			"AFW_TEST_SESSION_DIR="+dir,
			"AFW_TEST_SESSION_KEY="+key,
			"AFW_TEST_SESSION_LABEL="+string(label),
			"AFW_TEST_SESSION_SERVER=srv",
			fmt.Sprintf("AFW_TEST_SESSION_TOOL=proc-tool-%02d", i),
		)
		cmd.Stdout, cmd.Stderr = &outputs[i], &outputs[i]
		if err := cmd.Start(); err != nil {
			t.Fatalf("start worker %d: %v", i, err)
		}
		cmds[i] = cmd
	}
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("worker %d failed: %v\n%s", i, err, outputs[i].String())
		}
	}
	verifyConcurrentSessionResult(t, dir, key, "proc-tool-", workers)
}
