package pin

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

func tool(t *testing.T, js string) mcp.Tool {
	t.Helper()
	var tl mcp.Tool
	if err := json.Unmarshal([]byte(js), &tl); err != nil {
		t.Fatal(err)
	}
	return tl
}

func hash(t *testing.T, js string) string {
	t.Helper()
	h, err := Hash(tool(t, js))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

const base = `{"name":"t","description":"d","inputSchema":{"type":"object","properties":{"a":{"type":"number","maximum":10}}},"annotations":{"readOnlyHint":true}}`

func TestHashFormat(t *testing.T) {
	h := hash(t, base)
	if !strings.HasPrefix(h, "sha256:") || len(h) != len("sha256:")+64 {
		t.Errorf("hash = %q", h)
	}
}

func TestHashSameWhenIrrelevant(t *testing.T) {
	want := hash(t, base)
	tests := map[string]string{
		"key order and whitespace": `{ "annotations": {"readOnlyHint": true}, "inputSchema": {"properties": {"a": {"maximum": 10, "type": "number"}}, "type": "object"},
			"description": "d",   "name": "t" }`,
		"unknown tool field":    strings.Replace(base, `"name":"t"`, `"name":"t","_meta":{"x":1},"newSpecField":[1,2]`, 1),
		"empty title is absent": strings.Replace(base, `"name":"t"`, `"name":"t","title":""`, 1),
	}
	for name, js := range tests {
		if got := hash(t, js); got != want {
			t.Errorf("%s: hash changed", name)
		}
	}
}

func TestHashChanges(t *testing.T) {
	want := hash(t, base)
	tests := map[string]string{
		"description":        strings.Replace(base, `"d"`, `"d "`, 1),
		"name":               strings.Replace(base, `"name":"t"`, `"name":"u"`, 1),
		"title added":        strings.Replace(base, `"name":"t"`, `"name":"t","title":"T"`, 1),
		"schema property":    strings.Replace(base, `"maximum":10`, `"maximum":11`, 1),
		"schema new key":     strings.Replace(base, `"type":"number"`, `"type":"number","description":"x"`, 1),
		"annotation":         strings.Replace(base, `"readOnlyHint":true`, `"readOnlyHint":false`, 1),
		"annotation added":   strings.Replace(base, `"readOnlyHint":true`, `"readOnlyHint":true,"openWorldHint":true`, 1),
		"unknown annotation": strings.Replace(base, `"readOnlyHint":true`, `"readOnlyHint":true,"future":1`, 1),
		"output schema":      strings.Replace(base, `"annotations"`, `"outputSchema":{"type":"object"},"annotations"`, 1),
		"number spelling":    strings.Replace(base, `"maximum":10`, `"maximum":10.0`, 1),
	}
	for name, js := range tests {
		if got := hash(t, js); got == want {
			t.Errorf("%s: hash did not change", name)
		}
	}
}

// Numbers are compared as written: documented in Hash.
func TestHashNumbersKeepSpelling(t *testing.T) {
	a := hash(t, `{"name":"t","inputSchema":{"x":1}}`)
	b := hash(t, `{"name":"t","inputSchema":{"x":1.0}}`)
	c := hash(t, `{"name":"t","inputSchema":{"x":12345678901234567890}}`)
	d := hash(t, `{"name":"t","inputSchema":{"x":12345678901234567891}}`)
	if a == b {
		t.Error("1 and 1.0 hash the same")
	}
	if c == d {
		t.Error("big numbers lost precision")
	}
}

func TestHashRejectsTrailingData(t *testing.T) {
	_, err := Hash(mcp.Tool{Name: "t", InputSchema: json.RawMessage(`{} {}`)})
	if err == nil {
		t.Error("want an error")
	}
}

func TestSanitize(t *testing.T) {
	if got := Sanitize("a\x1b[31mb\n", 80); got != "a?[31mb?" {
		t.Errorf("got %q", got)
	}
	if got := Sanitize(strings.Repeat("x", 100), 80); got != strings.Repeat("x", 80)+"..." {
		t.Errorf("got %q", got)
	}
}
