package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseServerList(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "servers.txt")
	content := `# Comment line

filesystem | npx -y @modelcontextprotocol/server-filesystem {TMPDIR}
github | GITHUB_PERSONAL_ACCESS_TOKEN=dummy FOO=bar npx -y @modelcontextprotocol/server-github
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	specs, err := parseServerList(path)
	if err != nil {
		t.Fatalf("parseServerList: %v", err)
	}
	if len(specs) != 2 {
		t.Fatalf("got %d specs, want 2", len(specs))
	}
	if specs[0].Name != "filesystem" || len(specs[0].Env) != 0 || len(specs[0].CmdTemplate) != 4 {
		t.Errorf("unexpected specs[0]: %+v", specs[0])
	}
	if specs[1].Name != "github" || len(specs[1].Env) != 2 || specs[1].CmdTemplate[0] != "npx" {
		t.Errorf("unexpected specs[1]: %+v", specs[1])
	}
}

func TestParseServerListRejectsDuplicates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dup.txt")
	content := "a | echo hi\na | echo bye\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := parseServerList(path); err == nil {
		t.Fatal("expected error for duplicate server name")
	}
}
