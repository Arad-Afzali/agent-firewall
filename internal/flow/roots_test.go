package flow

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRootsPureCases(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatal(err)
	}

	roots := []string{proj}
	tests := []struct {
		name        string
		roots       []string
		dir         string
		args        string
		wantOutside bool
	}{
		{"empty roots skips check", nil, "", `{"path":"/etc/passwd"}`, false},
		{"exact root", roots, "", `{"path":"` + proj + `"}`, false},
		{"child inside root", roots, "", `{"path":"` + filepath.Join(proj, "a/b.txt") + `"}`, false},
		{"prefix sibling rejected", roots, "", `{"path":"` + proj + `2/a.txt"}`, true},
		{"slash root allows anything", []string{"/"}, "", `{"path":"` + filepath.Join(home, "any/file") + `"}`, false},
		{"text key ignored", roots, "", `{"content":"/etc/passwd","oldText":"../x","file_content":"/etc/shadow"}`, false},
		{"other key looks like path caught", roots, "", `{"arg":"/etc/passwd"}`, true},
		{"other key non-path ignored", roots, "", `{"arg":"plain-word"}`, false},
		{"other key dot caught", roots, "", `{"arg":"."}`, true},
		{"other key dotdot caught", roots, "", `{"arg":".."}`, true},
		{"other key rel dot slash caught", roots, proj, `{"arg":"./ok.txt"}`, false},
		{"other key rel dotdot slash caught", roots, proj, `{"arg":"../escape"}`, true},
		{"other key embedded dotdot caught", roots, proj, `{"arg":"a/../b"}`, true},
		{"object key path caught", roots, "", `{"/etc/passwd":"x"}`, true},
		{"tilde home outside proj", roots, "", `{"path":"~"}`, true},
		{"tilde sub inside proj", roots, "", `{"path":"~/proj/a.txt"}`, false},
		{"tilde other user outside", roots, "", `{"path":"~other/proj/a.txt"}`, true},
		{"dotdot component rejected even if cleans inside", roots, "", `{"path":"` + proj + `/sub/../a.txt"}`, true},
		{"nul byte rejected", roots, "", `{"path":"` + proj + `/a\u0000b"}`, true},
		{"relative joined to dir inside", roots, proj, `{"path":"sub/a.txt"}`, false},
		{"relative with empty dir rejected", roots, "", `{"path":"sub/a.txt"}`, true},
		{"relative with relative dir rejected", roots, "rel/dir", `{"path":"a.txt"}`, true},
		{"relative joined to outside dir rejected", roots, home, `{"path":"a.txt"}`, true},
		{"file url empty host allowed", roots, "", `{"path":"file://` + proj + `/a%20b.txt"}`, false},
		{"file url localhost allowed", roots, "", `{"path":"FILE://LOCALHOST` + proj + `/a.txt"}`, false},
		{"file url remote host rejected", roots, "", `{"path":"file://evil.example` + proj + `/a.txt"}`, true},
		{"file url userinfo rejected", roots, "", `{"path":"file://u@localhost` + proj + `/a.txt"}`, true},
		{"file url encoded dotdot rejected", roots, "", `{"path":"file://` + proj + `/%2e%2e/secret"}`, true},
		{"file url opaque rejected", roots, "", `{"path":"file:relative.txt"}`, true},
		{"scheme under path key is a relative path", roots, proj, `{"path":"a://../../secret"}`, true},
		{"scheme under other key with dotdot", roots, proj, `{"arg":"a://../../secret"}`, true},
		{"leading space under path key", roots, proj, `{"path":" /etc/passwd"}`, true},
		{"leading space under other key", roots, proj, `{"arg":" /etc/passwd"}`, true},
		{"nested object under path key checked", roots, "", `{"file":{"target":"relative.txt"}}`, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			items, err := walkArgs(json.RawMessage(tc.args))
			if err != nil {
				t.Fatalf("walkArgs: %v", err)
			}
			if got := checkRootsOutside(tc.roots, tc.dir, items); got != tc.wantOutside {
				t.Errorf("checkRootsOutside = %v, want %v", got, tc.wantOutside)
			}
		})
	}
}

func TestRootsSymlinksAndPermissions(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "proj")
	outside := filepath.Join(base, "outside")
	sub := filepath.Join(root, "sub")
	for _, d := range []string{root, outside, sub} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "ok.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	links := [][2]string{
		{outside, filepath.Join(root, "escape")},
		{sub, filepath.Join(root, "inside")},
		{filepath.Join(outside, "missing"), filepath.Join(root, "dangling")},
		{root, filepath.Join(base, "root-link")},
	}
	for _, l := range links {
		if err := os.Symlink(l[0], l[1]); err != nil {
			t.Fatal(err)
		}
	}

	cases := []struct {
		name        string
		roots       []string
		path        string
		wantOutside bool
	}{
		{"symlink inside existing file", []string{root}, filepath.Join(root, "inside/ok.txt"), false},
		{"symlink inside new file", []string{root}, filepath.Join(root, "inside/new.txt"), false},
		{"symlink escaping existing file", []string{root}, filepath.Join(root, "escape/secret.txt"), true},
		{"symlink escaping new file", []string{root}, filepath.Join(root, "escape/new.txt"), true},
		{"dangling symlink rejected", []string{root}, filepath.Join(root, "dangling"), true},
		{"child under dangling symlink rejected", []string{root}, filepath.Join(root, "dangling/child"), true},
		{"symlinked root allows target", []string{filepath.Join(base, "root-link")}, filepath.Join(sub, "ok.txt"), false},
		{"non-dir parent rejected", []string{root}, filepath.Join(sub, "ok.txt/child"), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			items := []argString{{value: tc.path, kind: kindPath}}
			if got := checkRootsOutside(tc.roots, "", items); got != tc.wantOutside {
				t.Errorf("checkRootsOutside(%q) = %v, want %v", tc.path, got, tc.wantOutside)
			}
		})
	}

	if os.Geteuid() != 0 {
		noPerm := filepath.Join(root, "locked")
		if err := os.Mkdir(noPerm, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(noPerm, 0o700) })
		items := []argString{{value: filepath.Join(noPerm, "file"), kind: kindPath}}
		if !checkRootsOutside([]string{root}, "", items) {
			t.Errorf("permission error path was allowed, want outside")
		}
	}
}
