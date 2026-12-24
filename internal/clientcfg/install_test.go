package clientcfg

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func snapshotTree(t *testing.T, root string) map[string]string {
	t.Helper()
	snap := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			snap[rel] = fmt.Sprintf("L:%s:%s", info.Mode(), target)
			return nil
		}
		if info.IsDir() {
			snap[rel] = fmt.Sprintf("D:%s", info.Mode())
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		snap[rel] = fmt.Sprintf("F:%s:%x", info.Mode(), b)
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotTree(%s): %v", root, err)
	}
	return snap
}

func TestInstallUninstallRoundTripAndIdempotency(t *testing.T) {
	home, cwd := fakeHome(t)
	stateDir := filepath.Join(t.TempDir(), "state")

	userFiles := []string{
		filepath.Join(home, ".claude.json"),
		desktopPath(home, goos),
		filepath.Join(home, ".cursor", "mcp.json"),
	}
	projFiles := []string{
		filepath.Join(cwd, ".mcp.json"),
		filepath.Join(cwd, ".cursor", "mcp.json"),
	}
	origBytes := map[string][]byte{}
	for _, p := range append(userFiles, projFiles...) {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		origBytes[p] = b
	}

	// Default install touches user configs only; project configs are skipped.
	rep, err := Install(InstallOptions{Home: home, CWD: cwd, AfwPath: testAfwPath, StateDir: stateDir})
	if err != nil || rep.HasProblems() || !rep.AnyChanged() {
		t.Fatalf("Install: err=%v problems=%v changed=%v", err, rep.HasProblems(), rep.AnyChanged())
	}
	for _, p := range projFiles {
		got, _ := os.ReadFile(p)
		if !bytes.Equal(got, origBytes[p]) {
			t.Errorf("project file %s was modified without --project", p)
		}
	}
	// Every project of ~/.claude.json, also the other project's server.
	if got, _ := os.ReadFile(userFiles[0]); !strings.Contains(string(got), `"--name", "elsewhere"`) {
		t.Error("server of another project in ~/.claude.json is not wrapped")
	}
	backups1, err := os.ReadDir(filepath.Join(stateDir, "backups"))
	if err != nil || len(backups1) != 3 {
		t.Fatalf("backups after first install = %d (err %v), want 3", len(backups1), err)
	}

	// Install a second time is a no-op and creates no new backups.
	rep2, err := Install(InstallOptions{Home: home, CWD: cwd, AfwPath: testAfwPath, StateDir: stateDir})
	if err != nil || rep2.HasProblems() || rep2.AnyChanged() {
		t.Fatalf("second Install: err=%v problems=%v changed=%v", err, rep2.HasProblems(), rep2.AnyChanged())
	}
	backups2, _ := os.ReadDir(filepath.Join(stateDir, "backups"))
	if len(backups2) != len(backups1) {
		t.Fatalf("second install created extra backups: %d -> %d", len(backups1), len(backups2))
	}

	// Now install with --project as well.
	repProj, err := Install(InstallOptions{Home: home, CWD: cwd, Project: true, AfwPath: testAfwPath, StateDir: stateDir})
	if err != nil || repProj.HasProblems() || !repProj.AnyChanged() {
		t.Fatalf("project Install: err=%v problems=%v", err, repProj.HasProblems())
	}

	// Uninstall from a totally different CWD restores every file byte for byte.
	unRep, err := Uninstall(UninstallOptions{Home: home, CWD: t.TempDir(), StateDir: stateDir})
	if err != nil || unRep.HasProblems() || !unRep.AnyChanged() {
		t.Fatalf("Uninstall: err=%v problems=%v", err, unRep.HasProblems())
	}
	for p, want := range origBytes {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s not restored byte for byte:\ngot:\n%s\nwant:\n%s", p, got, want)
		}
	}

	// Hand-wrapped entry in claude.json stayed and was reported.
	var sawStill bool
	for _, f := range unRep.Files {
		for _, e := range f.Entries {
			if e.Name == "wrapped" && e.Status == StatusStillWrapped {
				sawStill = true
			}
		}
	}
	if !sawStill {
		t.Error("hand-wrapped entry was not reported as still-wrapped")
	}
}

func TestInstallSettingsSurviveAndMergeNewServer(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	cfgPath := filepath.Join(home, ".claude.json")
	orig := `{"numStartups": 1, "mcpServers": {"a": {"command": "/bin/a"}}}`
	if err := os.WriteFile(cfgPath, []byte(orig), 0o640); err != nil {
		t.Fatal(err)
	}

	// First install wraps "a" (added_args=true).
	if _, err := Install(InstallOptions{Home: home, CWD: t.TempDir(), AfwPath: testAfwPath, StateDir: stateDir}); err != nil {
		t.Fatal(err)
	}
	// Verify permission bits preserved.
	fi, _ := os.Stat(cfgPath)
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("perm after install = %o, want 0640", fi.Mode().Perm())
	}

	// Client changes numStartups and user adds server "b".
	b, _ := os.ReadFile(cfgPath)
	updated := strings.Replace(string(b), `"numStartups": 1`, `"numStartups": 99`, 1)
	updated = strings.Replace(updated, `}}`, `}, "b": {"command": "/bin/b", "args": ["-v"]}}`, 1)
	if err := os.WriteFile(cfgPath, []byte(updated), 0o640); err != nil {
		t.Fatal(err)
	}

	// Second install wraps "b" and merges with "a" in install.json.
	rep2, err := Install(InstallOptions{Home: home, CWD: t.TempDir(), AfwPath: testAfwPath, StateDir: stateDir})
	if err != nil || !rep2.AnyChanged() {
		t.Fatalf("second Install: err=%v changed=%v", err, rep2.AnyChanged())
	}

	// Uninstall restores both "a" (removing added args) and "b", while keeping numStartups: 99!
	unRep, err := Uninstall(UninstallOptions{Home: home, CWD: t.TempDir(), StateDir: stateDir})
	if err != nil || unRep.HasProblems() {
		t.Fatalf("Uninstall: err=%v problems=%v", err, unRep.HasProblems())
	}
	after, _ := os.ReadFile(cfgPath)
	want := `{"numStartups": 99, "mcpServers": {"a": {"command": "/bin/a"}, "b": {"command": "/bin/b", "args": ["-v"]}}}`
	if string(after) != want {
		t.Fatalf("after uninstall:\ngot:  %s\nwant: %s", after, want)
	}
	fi, _ = os.Stat(cfgPath)
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("perm after uninstall = %o, want 0640", fi.Mode().Perm())
	}
}

func TestInstallRetryHookAndGiveUp(t *testing.T) {
	t.Run("retries once and succeeds", func(t *testing.T) {
		home := t.TempDir()
		stateDir := filepath.Join(t.TempDir(), "state")
		cfgPath := filepath.Join(home, ".cursor", "mcp.json")
		os.MkdirAll(filepath.Dir(cfgPath), 0o700)
		os.WriteFile(cfgPath, []byte(`{"v":1,"mcpServers":{"s":{"command":"npx"}}}`), 0o600)

		calls := 0
		rep, err := Install(InstallOptions{
			Home: home, CWD: t.TempDir(), AfwPath: testAfwPath, StateDir: stateDir,
			BeforeWrite: func(p string) {
				calls++
				if calls == 1 {
					os.WriteFile(p, []byte(`{"v":2,"mcpServers":{"s":{"command":"npx"}}}`), 0o600)
				}
			},
		})
		if err != nil || rep.HasProblems() || calls != 2 {
			t.Fatalf("err=%v problems=%v calls=%d", err, rep.HasProblems(), calls)
		}
		got, _ := os.ReadFile(cfgPath)
		if !strings.Contains(string(got), `"v":2`) || !strings.Contains(string(got), testAfwPath) {
			t.Fatalf("unexpected config: %s", got)
		}
	})

	t.Run("gives up after 3 retries", func(t *testing.T) {
		home := t.TempDir()
		stateDir := filepath.Join(t.TempDir(), "state")
		cfgPath := filepath.Join(home, ".cursor", "mcp.json")
		os.MkdirAll(filepath.Dir(cfgPath), 0o700)
		os.WriteFile(cfgPath, []byte(`{"v":0,"mcpServers":{"s":{"command":"npx"}}}`), 0o600)

		calls := 0
		rep, err := Install(InstallOptions{
			Home: home, CWD: t.TempDir(), AfwPath: testAfwPath, StateDir: stateDir,
			BeforeWrite: func(p string) {
				calls++
				os.WriteFile(p, []byte(fmt.Sprintf(`{"v":%d,"mcpServers":{"s":{"command":"npx"}}}`, calls)), 0o600)
			},
		})
		if err != nil {
			t.Fatalf("unexpected top-level error: %v", err)
		}
		if !rep.HasProblems() || calls != maxWriteRetries+1 {
			t.Fatalf("expected failure after %d attempts, got problems=%v calls=%d", maxWriteRetries+1, rep.HasProblems(), calls)
		}
		if left, _ := os.ReadDir(filepath.Join(stateDir, "backups")); len(left) != 0 {
			t.Errorf("%d backups left of a file that was never replaced", len(left))
		}
		if got, _ := os.ReadFile(cfgPath); strings.Contains(string(got), testAfwPath) {
			t.Error("the client's last change was overwritten")
		}
	})

	t.Run("uninstall retries once and succeeds", func(t *testing.T) {
		home := t.TempDir()
		stateDir := filepath.Join(t.TempDir(), "state")
		cfgPath := filepath.Join(home, ".cursor", "mcp.json")
		os.MkdirAll(filepath.Dir(cfgPath), 0o700)
		os.WriteFile(cfgPath, []byte(`{"v":1,"mcpServers":{"s":{"command":"npx"}}}`), 0o600)

		if _, err := Install(InstallOptions{Home: home, CWD: t.TempDir(), AfwPath: testAfwPath, StateDir: stateDir}); err != nil {
			t.Fatal(err)
		}
		wrapped, _ := os.ReadFile(cfgPath)
		calls := 0
		rep, err := Uninstall(UninstallOptions{
			Home: home, CWD: t.TempDir(), StateDir: stateDir,
			BeforeWrite: func(p string) {
				calls++
				if calls == 1 {
					os.WriteFile(p, bytes.Replace(wrapped, []byte(`"v":1`), []byte(`"v":2`), 1), 0o600)
				}
			},
		})
		if err != nil || rep.HasProblems() || calls != 2 {
			t.Fatalf("err=%v problems=%v calls=%d", err, rep.HasProblems(), calls)
		}
		got, _ := os.ReadFile(cfgPath)
		if string(got) != `{"v":2,"mcpServers":{"s":{"command":"npx"}}}` {
			t.Fatalf("unexpected config: %s", got)
		}
	})
}

func TestSymlinksPermissionsAndFileRefusals(t *testing.T) {
	t.Run("symlinked user config stays a symlink", func(t *testing.T) {
		root := t.TempDir()
		home := filepath.Join(root, "home")
		dotfiles := filepath.Join(root, "dotfiles")
		stateDir := filepath.Join(root, "state")
		os.MkdirAll(filepath.Join(home, ".cursor"), 0o700)
		os.MkdirAll(dotfiles, 0o700)

		target := filepath.Join(dotfiles, "cursor-mcp.json")
		os.WriteFile(target, []byte(`{"mcpServers":{"n":{"command":"python3"}}}`), 0o644)
		link := filepath.Join(home, ".cursor", "mcp.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}

		rep, err := Install(InstallOptions{Home: home, CWD: t.TempDir(), AfwPath: testAfwPath, StateDir: stateDir})
		if err != nil || rep.HasProblems() || !rep.AnyChanged() {
			t.Fatalf("Install: err=%v problems=%v", err, rep.HasProblems())
		}
		lfi, err := os.Lstat(link)
		if err != nil || lfi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("user config symlink was replaced instead of updating target")
		}
		got, _ := os.ReadFile(target)
		if !strings.Contains(string(got), testAfwPath) {
			t.Fatalf("target not updated: %s", got)
		}
		fi, _ := os.Stat(target)
		if fi.Mode().Perm() != 0o644 {
			t.Fatalf("target perm = %o, want 0644", fi.Mode().Perm())
		}
	})

	t.Run("symlinked project config refused", func(t *testing.T) {
		root := t.TempDir()
		cwd := filepath.Join(root, "proj")
		os.MkdirAll(cwd, 0o700)
		outside := filepath.Join(root, "outside.json")
		os.WriteFile(outside, []byte(`{"mcpServers":{"x":{"command":"npx"}}}`), 0o600)
		os.Symlink(outside, filepath.Join(cwd, ".mcp.json"))

		rep, err := Install(InstallOptions{Home: t.TempDir(), CWD: cwd, Project: true, AfwPath: testAfwPath, StateDir: filepath.Join(root, "state")})
		if err != nil || !rep.HasProblems() {
			t.Fatalf("expected project symlink refusal, err=%v rep=%+v", err, rep)
		}
		got, _ := os.ReadFile(outside)
		if strings.Contains(string(got), testAfwPath) {
			t.Fatal("symlink target was modified")
		}
	})

	t.Run("symlinked .cursor parent refused", func(t *testing.T) {
		root := t.TempDir()
		cwd := filepath.Join(root, "proj")
		os.MkdirAll(cwd, 0o700)
		outsideDir := filepath.Join(root, "outside")
		os.MkdirAll(outsideDir, 0o700)
		os.WriteFile(filepath.Join(outsideDir, "mcp.json"), []byte(`{"mcpServers":{"x":{"command":"npx"}}}`), 0o600)
		os.Symlink(outsideDir, filepath.Join(cwd, ".cursor"))

		rep, err := Install(InstallOptions{Home: t.TempDir(), CWD: cwd, Project: true, AfwPath: testAfwPath, StateDir: filepath.Join(root, "state")})
		if err != nil || !rep.HasProblems() {
			t.Fatalf("expected .cursor symlink refusal, err=%v rep=%+v", err, rep)
		}
		if got, _ := os.ReadFile(filepath.Join(outsideDir, "mcp.json")); strings.Contains(string(got), testAfwPath) {
			t.Error("symlink target was modified")
		}
	})

	t.Run("read-only, non-regular and oversized files refused", func(t *testing.T) {
		home := t.TempDir()
		roPath := filepath.Join(home, ".claude.json")
		os.WriteFile(roPath, []byte(`{"mcpServers":{"x":{"command":"npx"}}}`), 0o444)
		// Directory where cursor mcp.json should be.
		os.MkdirAll(filepath.Join(home, ".cursor", "mcp.json"), 0o700)
		// Oversized Claude Desktop config.
		deskPath := desktopPath(home, goos)
		os.MkdirAll(filepath.Dir(deskPath), 0o700)
		big := make([]byte, maxConfigSize+10)
		copy(big, `{"mcpServers":{}}`)
		os.WriteFile(deskPath, big, 0o600)

		rep, err := Install(InstallOptions{Home: home, CWD: t.TempDir(), AfwPath: testAfwPath, StateDir: filepath.Join(t.TempDir(), "state")})
		if err != nil || !rep.HasProblems() || len(rep.Files) != 3 {
			t.Fatalf("err=%v rep=%+v", err, rep)
		}
		for _, f := range rep.Files {
			if f.Err == nil {
				t.Errorf("expected refusal for %s", f.Path)
			}
		}
	})
}

func TestDryRunLeavesTreeIdentical(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cwd := filepath.Join(root, "cwd")
	stateDir := filepath.Join(root, "afw-home", "state")
	os.MkdirAll(home, 0o700)
	os.MkdirAll(cwd, 0o700)
	b, _ := os.ReadFile("testdata/claude.json")
	os.WriteFile(filepath.Join(home, ".claude.json"), b, 0o600)
	b2, _ := os.ReadFile("testdata/mcp.json")
	os.WriteFile(filepath.Join(cwd, ".mcp.json"), b2, 0o600)

	before := snapshotTree(t, root)

	rep, err := Install(InstallOptions{Home: home, CWD: cwd, Project: true, DryRun: true, AfwPath: testAfwPath, StateDir: stateDir})
	if err != nil || rep.HasProblems() || !rep.AnyChanged() {
		t.Fatalf("dry-run Install: err=%v problems=%v changed=%v", err, rep.HasProblems(), rep.AnyChanged())
	}
	afterInstall := snapshotTree(t, root)
	if fmt.Sprint(before) != fmt.Sprint(afterInstall) {
		t.Fatalf("dry-run Install modified tree:\nbefore=%v\nafter=%v", before, afterInstall)
	}

	unRep, err := Uninstall(UninstallOptions{Home: home, CWD: cwd, All: true, Project: true, DryRun: true, StateDir: stateDir})
	if err != nil || unRep.HasProblems() {
		t.Fatalf("dry-run Uninstall: err=%v problems=%v", err, unRep.HasProblems())
	}
	afterUninstall := snapshotTree(t, root)
	if fmt.Sprint(before) != fmt.Sprint(afterUninstall) {
		t.Fatalf("dry-run Uninstall modified tree:\nbefore=%v\nafter=%v", before, afterUninstall)
	}
}

func TestCorruptRecordRefused(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"invalid json", `{`},
		{"unknown field", `{"version":1,"files":{},"extra":true}`},
		{"bad version", `{"version":2,"files":{}}`},
		{"trailing value", `{"version":1,"files":{}}{}`},
		{"missing files", `{"version":1}`},
		{"bad client", `{"version":1,"files":{"/a":{"client":"vim","scope":"user","entries":[]}}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			stateDir := t.TempDir()
			cfgPath := filepath.Join(home, ".claude.json")
			orig := `{"mcpServers":{"s":{"command":"npx"}}}`
			os.WriteFile(cfgPath, []byte(orig), 0o600)
			os.WriteFile(filepath.Join(stateDir, "install.json"), []byte(tc.body), 0o600)

			if _, err := Install(InstallOptions{Home: home, CWD: t.TempDir(), AfwPath: testAfwPath, StateDir: stateDir}); err == nil {
				t.Error("Install succeeded with corrupt record")
			}
			if _, err := Uninstall(UninstallOptions{Home: home, CWD: t.TempDir(), StateDir: stateDir}); err == nil {
				t.Error("Uninstall succeeded with corrupt record")
			}
			got, _ := os.ReadFile(cfgPath)
			if string(got) != orig {
				t.Fatal("config was modified despite corrupt record")
			}
		})
	}
}

func TestConcurrentInstallsUnderRace(t *testing.T) {
	home, cwd := fakeHome(t)
	stateDir := filepath.Join(t.TempDir(), "state")

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep, err := Install(InstallOptions{Home: home, CWD: cwd, AfwPath: testAfwPath, StateDir: stateDir})
			if err != nil {
				errs <- err
				return
			}
			if rep.HasProblems() {
				errs <- fmt.Errorf("problems: %+v", rep)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	// Uninstall must cleanly restore everything.
	un, err := Uninstall(UninstallOptions{Home: home, CWD: cwd, StateDir: stateDir})
	if err != nil || un.HasProblems() {
		t.Fatalf("Uninstall after concurrent install: err=%v rep=%+v", err, un)
	}
}

func TestBackupNameClashAndUninstallMissingAndAll(t *testing.T) {
	home := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	fixedNow := func() time.Time { return time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC) }

	cfgPath := filepath.Join(home, ".cursor", "mcp.json")
	os.MkdirAll(filepath.Dir(cfgPath), 0o700)
	os.WriteFile(cfgPath, []byte(`{"mcpServers":{"n":{"command":"python3"}}}`), 0o600)

	// Install, uninstall, install again with the exact same timestamp -> 3 distinct backups!
	rep1, err := Install(InstallOptions{Home: home, CWD: t.TempDir(), AfwPath: testAfwPath, StateDir: stateDir, Now: fixedNow})
	if err != nil || !rep1.AnyChanged() {
		t.Fatalf("rep1: %v", err)
	}
	un1, err := Uninstall(UninstallOptions{Home: home, CWD: t.TempDir(), StateDir: stateDir, Now: fixedNow})
	if err != nil || !un1.AnyChanged() {
		t.Fatalf("un1: %v", err)
	}
	rep2, err := Install(InstallOptions{Home: home, CWD: t.TempDir(), AfwPath: testAfwPath, StateDir: stateDir, Now: fixedNow})
	if err != nil || !rep2.AnyChanged() {
		t.Fatalf("rep2: %v", err)
	}

	bdir := filepath.Join(stateDir, "backups")
	for _, wantName := range []string{
		"cursor-20261224T100000Z.json",
		"cursor-20261224T100000Z-2.json",
		"cursor-20261224T100000Z-3.json",
	} {
		fi, err := os.Stat(filepath.Join(bdir, wantName))
		if err != nil {
			t.Errorf("missing backup %s: %v", wantName, err)
			continue
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("backup %s mode = %o, want 0600", wantName, fi.Mode().Perm())
		}
	}

	// Delete the config file, then uninstall -> dropped from record and reported Missing.
	os.Remove(cfgPath)
	unMissing, err := Uninstall(UninstallOptions{Home: home, CWD: t.TempDir(), StateDir: stateDir})
	if err != nil || unMissing.HasProblems() || len(unMissing.Files) != 1 || !unMissing.Files[0].Missing {
		t.Fatalf("unMissing: err=%v files=%+v", err, unMissing.Files)
	}
	rec, err := loadRecord(recordPath(stateDir))
	if err != nil || len(rec.Files) != 0 {
		t.Fatalf("record after missing uninstall: %+v, err=%v", rec, err)
	}

	// Hand-wrapped file + uninstall --all unwraps it.
	os.WriteFile(cfgPath, []byte(`{"mcpServers":{"hand":{"command":"/usr/local/bin/afw","args":["proxy","--name","hand","--","node","app.js"]}}}`), 0o600)
	unAll, err := Uninstall(UninstallOptions{Home: home, CWD: t.TempDir(), All: true, StateDir: stateDir})
	if err != nil || unAll.HasProblems() || !unAll.AnyChanged() {
		t.Fatalf("unAll: err=%v rep=%+v", err, unAll)
	}
	got, _ := os.ReadFile(cfgPath)
	if string(got) != `{"mcpServers":{"hand":{"command":"node","args":["app.js"]}}}` {
		t.Fatalf("after --all: %s", got)
	}
}

func TestValidateExecutable(t *testing.T) {
	root := t.TempDir()
	realBin := filepath.Join(root, "cellar", "afw-1.0")
	linkBin := filepath.Join(root, "bin", "afw")
	os.MkdirAll(filepath.Dir(realBin), 0o700)
	os.MkdirAll(filepath.Dir(linkBin), 0o700)
	os.WriteFile(realBin, []byte("x"), 0o755)
	os.Symlink(realBin, linkBin)

	// Symlink is NOT resolved, so base name remains "afw".
	got, err := ValidateExecutable(linkBin)
	if err != nil || got != linkBin {
		t.Fatalf("ValidateExecutable(symlink) = (%q, %v), want %q", got, err, linkBin)
	}
	if _, err := ValidateExecutable("/usr/local/bin/mytool"); err == nil {
		t.Error("expected refusal for non-afw basename")
	}
	if _, err := ValidateExecutable("/tmp/go-build123456/b001/exe/afw"); err == nil {
		t.Error("expected refusal for go-build path")
	}
	if _, err := ValidateExecutable("/opt/\xff/afw"); err == nil {
		t.Error("expected refusal for a path that JSON cannot hold")
	}
}

// A config that cannot be written must stay recorded, or uninstall would not
// know about entries that are still behind afw.
func TestFailedUninstallKeepsRecord(t *testing.T) {
	home, stateDir := t.TempDir(), filepath.Join(t.TempDir(), "state")
	cfgPath := filepath.Join(home, ".claude.json")
	orig := `{"mcpServers":{"s":{"command":"npx"}}}`
	os.WriteFile(cfgPath, []byte(orig), 0o600)
	if _, err := Install(InstallOptions{Home: home, AfwPath: testAfwPath, StateDir: stateDir}); err != nil {
		t.Fatal(err)
	}
	os.Chmod(cfgPath, 0o400)
	if rep, err := Uninstall(UninstallOptions{Home: home, StateDir: stateDir}); err != nil || !rep.HasProblems() {
		t.Fatalf("err=%v rep=%+v, want a problem", err, rep)
	}
	os.Chmod(cfgPath, 0o600)
	if rep, err := Uninstall(UninstallOptions{Home: home, StateDir: stateDir}); err != nil || rep.HasProblems() {
		t.Fatalf("err=%v rep=%+v", err, rep)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != orig {
		t.Errorf("config = %s", got)
	}
}
