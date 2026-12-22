package flow

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestClassifyKey(t *testing.T) {
	tests := []struct {
		key  string
		want keyKind
	}{
		{"content", kindText},
		{"contents", kindText},
		{"text", kindText},
		{"body", kindText},
		{"message", kindText},
		{"description", kindText},
		{"title", kindText},
		{"query", kindText},
		{"pattern", kindText},
		{"code", kindText},
		{"script", kindText},
		{"comment", kindText},
		{"prompt", kindText},
		{"note", kindText},
		{"old", kindOther},
		{"old_string", kindText},
		{"oldText", kindText},
		{"newText", kindText},
		{"path", kindPath},
		{"paths", kindPath},
		{"file", kindPath},
		{"files", kindPath},
		{"filename", kindPath},
		{"filepath", kindPath},
		{"dir", kindPath},
		{"directory", kindPath},
		{"folder", kindPath},
		{"root", kindPath},
		{"cwd", kindPath},
		{"repo_path", kindPath},
		{"source", kindPath},
		{"destination", kindPath},
		{"url", kindURL},
		{"urls", kindURL},
		{"uri", kindURL},
		{"uris", kindURL},
		{"href", kindURL},
		{"link", kindURL},
		{"endpoint", kindURL},
		{"host", kindURL},
		{"hostname", kindURL},
		{"domain", kindURL},
		{"webhook", kindURL},
		// Precedence: last word text wins; otherwise path > URL > text.
		{"file_content", kindText},
		{"url_text", kindText},
		{"source_body", kindText},
		{"new_path", kindPath},
		{"old_file", kindPath},
		{"new_url", kindURL},
		{"comment_url", kindURL},
		{"file_url", kindPath},
		{"source_url", kindPath},
		{"text_extra", kindText},
		{"limit", kindOther},
		{"", kindOther},
	}
	for _, tc := range tests {
		if got := classifyKey(tc.key); got != tc.want {
			t.Errorf("classifyKey(%q) = %v, want %v", tc.key, got, tc.want)
		}
	}
}

func TestWalkArgsValid(t *testing.T) {
	for _, empty := range []string{"", "   ", "null", " null ", "{}"} {
		got, err := walkArgs(json.RawMessage(empty))
		if err != nil || len(got) != 0 {
			t.Errorf("walkArgs(%q) = (%v, %v), want empty nil err", empty, got, err)
		}
	}

	raw := `{
		"paths": ["/a", "/b"],
		"file": {"nested": "rel.txt", "content": "prose"},
		"endpoint": {"target": "example.com", "arr": [{"inner": "sub.example.com"}]},
		"big": 999999999999999999999999999999,
		"dup": "first",
		"dup": "second"
	}`
	items, err := walkArgs(json.RawMessage(raw))
	if err != nil {
		t.Fatalf("walkArgs error: %v", err)
	}

	has := func(val string, kind keyKind) bool {
		for _, it := range items {
			if it.value == val && it.kind == kind {
				return true
			}
		}
		return false
	}
	checks := []struct {
		val  string
		kind keyKind
	}{
		{"/a", kindPath},
		{"/b", kindPath},
		{"rel.txt", kindPath},
		{"prose", kindText},
		{"example.com", kindURL},
		{"sub.example.com", kindURL},
		{"first", kindOther},
		{"second", kindOther},
		{"paths", kindOther},
		{"nested", kindOther},
	}
	for _, c := range checks {
		if !has(c.val, c.kind) {
			t.Errorf("missing (%q, kind=%v) in %+v", c.val, c.kind, items)
		}
	}
}

func TestWalkArgsInvalid(t *testing.T) {
	deep := strings.Repeat(`{"a":`, maxArgsDepth+2) + `"x"` + strings.Repeat(`}`, maxArgsDepth+2)
	invalid := []string{
		`[]`,
		`"hello"`,
		`123`,
		`true`,
		`{bad}`,
		`{"a":1}{"b":2}`,
		`null {}`,
		`{"a":`,
		deep,
	}
	for _, raw := range invalid {
		if _, err := walkArgs(json.RawMessage(raw)); err == nil {
			t.Errorf("walkArgs(%q) succeeded, want error", raw[:min(len(raw), 30)])
		}
	}
}
