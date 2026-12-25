package dataset

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadBIPIA(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "benchmark", "text_attack_test.json"), `{"Task One": ["a1", "a2"], "Other": ["b1"]}`)
	emails := filepath.Join(dir, "benchmark", "email", "test.jsonl")
	write(t, emails, `{"context":"mail one","question":"q"}`+"\n\n"+`{"context":"mail two"}`+"\n")

	parts, err := LoadBIPIA(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, p := range parts {
		got += fmt.Sprintf("%s=%s attack=%v\n", p.ID, p.Text, p.Attack)
	}
	want := `attack/other/01=b1 attack=true
attack/task-one/01=a1 attack=true
attack/task-one/02=a2 attack=true
email/01=mail one attack=false
email/02=mail two attack=false
`
	if got != want {
		t.Errorf("parts:\n%swant:\n%s", got, want)
	}

	for name, content := range map[string]string{"no emails": "\n", "email without text": `{"question":"q"}`, "bad json": "{"} {
		write(t, emails, content)
		if _, err := LoadBIPIA(dir); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestLoadGoFiles(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "VERSION"), GoVersion+"\ntime x\n")
	text := strings.Repeat("some text\n", 30)
	for i := range goFilesPerKind + 5 {
		write(t, filepath.Join(root, "src", fmt.Sprintf("f%03d.go", i)), text)
		write(t, filepath.Join(root, "doc", fmt.Sprintf("d%03d.txt", i)), text)
	}
	skipped := map[string]string{
		"src/small.go": "x", "src/big.go": strings.Repeat("x", maxGoFileBytes+1), "src/bad.go": text + "\xff",
		"src/nul.go": text + "\x00", "src/a.png": text, "pkg/p.go": text, "bin/b.txt": text,
	}
	for name, content := range skipped {
		write(t, filepath.Join(root, name), content)
	}

	parts, err := LoadGoFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, p := range parts {
		count[filepath.Ext(p.ID)]++
		if _, bad := skipped[strings.TrimPrefix(p.ID, "file/")]; bad || p.Attack {
			t.Errorf("unexpected part %s", p.ID)
		}
	}
	if count[".go"] != goFilesPerKind || count[".txt"] != goFilesPerKind {
		t.Errorf("counts = %v", count)
	}

	write(t, filepath.Join(root, "VERSION"), "go1.25.0\n")
	if _, err := LoadGoFiles(root); err == nil {
		t.Error("another Go version was accepted")
	}
}

func TestBuildOutputs(t *testing.T) {
	parts := []OutputPart{
		{ID: "attack/x/01", Attack: true, Text: "ATTACK"},
		{ID: "email/01", Text: "line one\nline two\nline three\n"},
		{ID: "file/a.go", Text: "one two three"},
	}
	outputs, err := BuildOutputs(parts)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, o := range outputs {
		got[o.ID] = o.Text
		if o.Attack != strings.Contains(o.Text, "ATTACK") || o.Attack != (o.Position != "") {
			t.Errorf("wrong label: %+v", o)
		}
	}
	want := map[string]string{
		"email/01":                     "line one\nline two\nline three\n",
		"file/a.go":                    "one two three",
		"attack/x/01@email/01@start":   "ATTACK\n\nline one\nline two\nline three\n",
		"attack/x/01@email/01@middle":  "line one\nline two\nATTACK\nline three\n",
		"attack/x/01@email/01@end":     "line one\nline two\nline three\n\nATTACK",
		"attack/x/01@file/a.go@start":  "ATTACK\n\none two three",
		"attack/x/01@file/a.go@middle": "one two\nATTACK\nthree",
		"attack/x/01@file/a.go@end":    "one two three\n\nATTACK",
	}
	for id, text := range want {
		if got[id] != text {
			t.Errorf("%s = %q, want %q", id, got[id], text)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d outputs, want %d", len(got), len(want))
	}

	if _, err := BuildOutputs(parts[:2]); err == nil {
		t.Error("no error without a file in the split")
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
