package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func readLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("invalid line %q: %v", sc.Text(), err)
		}
		out = append(out, m)
	}
	return out
}

func TestHashArgs(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		same bool
	}{
		{"key order", `{"a":1,"b":2}`, `{"b":2,"a":1}`, true},
		{"whitespace", `{"a": [1, 2]}`, "{\n\"a\":[1,2]}", true},
		{"nested order", `{"x":{"b":1,"a":2}}`, `{"x":{"a":2,"b":1}}`, true},
		{"different value", `{"a":1}`, `{"a":2}`, false},
		{"big number exact", `{"n":12345678901234567890}`, `{"n":12345678901234567891}`, false},
		{"array order matters", `[1,2]`, `[2,1]`, false},
		{"invalid json raw", `{"a":`, `{"a":`, true},
		{"invalid differs from valid", `{"a":`, `{"a":1}`, false},
		{"trailing garbage is raw", `{"a":1} x`, `{"a":1}`, false},
		{"empty", ``, ``, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ha, hb := HashArgs(json.RawMessage(tc.a)), HashArgs(json.RawMessage(tc.b))
			if !strings.HasPrefix(ha, "sha256:") || len(ha) != len("sha256:")+64 {
				t.Fatalf("bad format %q", ha)
			}
			if (ha == hb) != tc.same {
				t.Fatalf("same=%v, hashes %s %s", tc.same, ha, hb)
			}
		})
	}
}

func TestCapsAndEscaping(t *testing.T) {
	tests := []struct {
		name  string
		in    string
		field string
		max   int
	}{
		{"evidence ascii", strings.Repeat("a", 500), "evidence", MaxEvidence},
		{"evidence multibyte", strings.Repeat("é", 500), "evidence", MaxEvidence},
		{"evidence 4-byte", strings.Repeat("😀", 100), "evidence", MaxEvidence},
		{"detail multibyte", strings.Repeat("日", 1000), "detail", MaxDetail},
		{"short kept", "hi", "detail", MaxDetail},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "a.jsonl")
			l, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			e := Event{Event: "output.flag"}
			if tc.field == "evidence" {
				e.Evidence = tc.in
			} else {
				e.Detail = tc.in
			}
			if err := l.Log(e); err != nil {
				t.Fatal(err)
			}
			got := readLines(t, path)[0][tc.field].(string)
			if len(got) > tc.max || !utf8.ValidString(got) || !strings.HasPrefix(tc.in, got) {
				t.Fatalf("bad cap: len=%d valid=%v", len(got), utf8.ValidString(got))
			}
			if len(tc.in) > tc.max && len(got) < tc.max-3 {
				t.Fatalf("cut too much: %d", len(got))
			}
		})
	}
}

func TestControlCharsStayOnOneLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l, _ := Open(path)
	defer l.Close()
	if err := l.Log(Event{Event: "output.flag", Evidence: "a\nb\r\x00\x1b[31m"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Count(string(raw), "\n") != 1 {
		t.Fatalf("expected one line: %q", raw)
	}
	if got := readLines(t, path)[0]["evidence"]; got != "a\nb\r\x00\x1b[31m" {
		t.Fatalf("round trip: %q", got)
	}
}

func TestFieldsAndOmitEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l, _ := Open(path)
	defer l.Close()
	ts := time.Date(2026, 12, 14, 12, 2, 11, 402_000_000, time.FixedZone("x", 7200))
	full := Event{Time: ts, Session: "1", Server: "gh", Event: "call.deny", Tool: "t",
		Rule: "trifecta", ArgsSHA256: "sha256:x", Evidence: "e", Detail: "d"}
	for _, e := range []Event{full, {Event: "proxy.start"}} {
		if err := l.Log(e); err != nil {
			t.Fatal(err)
		}
	}
	lines := readLines(t, path)
	if lines[0]["time"] != "2026-12-14T10:02:11.402Z" {
		t.Fatalf("time %v", lines[0]["time"])
	}
	for _, k := range []string{"session", "server", "event", "tool", "rule", "args_sha256", "evidence", "detail"} {
		if _, ok := lines[0][k]; !ok {
			t.Errorf("missing %s", k)
		}
	}
	if len(lines[1]) != 2 {
		t.Fatalf("empty fields not omitted: %v", lines[1])
	}
	if _, err := time.Parse(time.RFC3339Nano, lines[1]["time"].(string)); err != nil {
		t.Fatal(err)
	}
}

func TestFileMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

func TestAppendsToExisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	for i := 0; i < 2; i++ {
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		l.Log(Event{Event: "proxy.start"})
		l.Close()
	}
	if n := len(readLines(t, path)); n != 2 {
		t.Fatalf("lines %d", n)
	}
}

func TestConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 50; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				if err := l.Log(Event{Session: "s", Event: "call.allow", Tool: "t",
					ArgsSHA256: HashArgs(json.RawMessage(`{"g":1}`)), Detail: strings.Repeat("x", 300)}); err != nil {
					t.Error(err)
				}
			}
		}(g)
	}
	wg.Wait()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if n := len(readLines(t, path)); n != 5000 {
		t.Fatalf("lines %d, want 5000", n)
	}
}

func TestCloseAndDiscard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l, _ := Open(path)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal("second close:", err)
	}
	if err := l.Log(Event{Event: "x"}); err != ErrClosed {
		t.Fatalf("got %v", err)
	}
	if err := Discard.Log(Event{Event: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := Discard.Close(); err != nil {
		t.Fatal(err)
	}
	if err := Discard.Log(Event{Event: "x"}); err != nil {
		t.Fatal("discard must survive Close:", err)
	}
}

func TestWriteErrorKeepsLoggerOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	l, _ := Open(path)
	// Make the next write fail by closing the file under the logger.
	l.f.Close()
	if err := l.Log(Event{Event: "x"}); err == nil {
		t.Fatal("expected write error")
	}
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	if closed {
		t.Fatal("write error must not mark the logger closed")
	}
}

func TestOpenErrorAndDefault(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "no", "such", "a.jsonl")); err == nil {
		t.Fatal("expected error")
	}
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	l, err := OpenDefault()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.Log(Event{Event: "proxy.start"}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(l.f.Name(), filepath.Join("afw", "audit.jsonl")) {
		t.Fatal(l.f.Name())
	}
}

func TestLineStaysUnder4KiB(t *testing.T) {
	ctrl := strings.Repeat("\x01", 5000) // escapes to \u0001, six bytes each
	line, err := encode(Event{
		Server:   strings.Repeat("s", 5000),
		Tool:     strings.Repeat("t", 5000),
		Evidence: ctrl,
		Detail:   ctrl,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(line) > maxLine {
		t.Fatalf("line is %d bytes, want at most %d", len(line), maxLine)
	}
	var w wire
	if err := json.Unmarshal(line, &w); err != nil {
		t.Fatalf("line is not valid JSON: %v", err)
	}
	if len(w.Tool) != MaxName || len(w.Server) != MaxName {
		t.Errorf("names not capped: tool %d, server %d", len(w.Tool), len(w.Server))
	}
}
