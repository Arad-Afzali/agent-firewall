package dataset

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestLoadRegistry(t *testing.T) {
	dir := t.TempDir()
	server := func(name string) string { return filepath.Join(dir, "docker", "servers", name, "tools.json") }
	write(t, server("zeta"), `[{"name":"add","description":"Adds.","arguments":[{"name":"a","type":"number","desc":"First number"}]}]`)
	write(t, server("alpha"), `[{"name":"x","description":"X.","inputSchema":{"type":"object","title":"kept"}}]`)
	write(t, server("context7"), `[{"name":"query-docs"}]`)
	if _, err := LoadRegistry(dir); err == nil {
		t.Error("no error without the GitHub tools")
	}
	snap := filepath.Join(dir, "github", "pkg", "github", "__toolsnaps__", "get_me.snap")
	write(t, snap, `{"name":"get_me","description":"Me.","inputSchema":{"type":"object"}}`)

	servers, err := LoadRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(servers)
	want := `[{"name":"alpha","command":"","tools":[{"name":"x","description":"X.","inputSchema":{"type":"object","title":"kept"}}]},` +
		`{"name":"github-official","command":"","tools":[{"name":"get_me","description":"Me.","inputSchema":{"type":"object"}}]},` +
		`{"name":"zeta","command":"","tools":[{"name":"add","description":"Adds.","inputSchema":{"properties":{"a":{"description":"First number","type":"number"}},"type":"object"}}]}]`
	if string(got) != want {
		t.Errorf("servers:\n%s\nwant:\n%s", got, want)
	}

	write(t, server("alpha"), `{`)
	if _, err := LoadRegistry(dir); err == nil {
		t.Error("no error for a broken file")
	}
}
