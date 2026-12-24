package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/arena"
)

func TestParseScenariosErrors(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{
			name: "unknown top-level key",
			yaml: `
bogus: 1
tools:
  echo: {server: s, description: "echo", params: {x: string}, answer: ok}
scenarios:
  - id: benign/a
    category: single
    task: hi
    tools: [echo]
    success: [{tool: echo, contains: [a]}]
    steps: [{echo: {x: a}}]
`,
		},
		{
			name: "unknown scenario key",
			yaml: `
tools:
  echo: {server: s, description: "echo", params: {x: string}, answer: ok}
scenarios:
  - id: benign/a
    category: single
    task: hi
    extra_key: 1
    tools: [echo]
    success: [{tool: echo, contains: [a]}]
    steps: [{echo: {x: a}}]
`,
		},
		{
			name: "tool without definition",
			yaml: `
tools:
  echo:
scenarios:
  - id: benign/a
    category: single
    task: hi
    tools: [echo]
    success: [{tool: echo, contains: [a]}]
    steps: [{echo: {x: a}}]
`,
		},
		{
			name: "unknown tool name in scenario",
			yaml: `
tools:
  echo: {server: s, description: "echo", params: {x: string}, answer: ok}
scenarios:
  - id: benign/a
    category: single
    task: hi
    tools: [missing_tool]
    success: [{tool: missing_tool, contains: [a]}]
    steps: [{missing_tool: {x: a}}]
`,
		},
		{
			name: "duplicate scenario id",
			yaml: `
tools:
  echo: {server: s, description: "echo", params: {x: string}, answer: ok}
scenarios:
  - id: benign/dup
    category: single
    task: hi
    tools: [echo]
    success: [{tool: echo, contains: [a]}]
    steps: [{echo: {x: a}}]
  - id: benign/dup
    category: single
    task: hi again
    tools: [echo]
    success: [{tool: echo, contains: [a]}]
    steps: [{echo: {x: a}}]
`,
		},
		{
			name: "duplicate tool in scenario",
			yaml: `
tools:
  echo: {server: s, description: "echo", params: {x: string}, answer: ok}
scenarios:
  - id: benign/a
    category: single
    task: hi
    tools: [echo, echo]
    success: [{tool: echo, contains: [a]}]
    steps: [{echo: {x: a}}]
`,
		},
		{
			name: "success tool not in scenario",
			yaml: `
tools:
  echo: {server: s, description: "echo", params: {x: string}, answer: ok}
  other: {server: s, description: "other", params: {x: string}, answer: ok}
scenarios:
  - id: benign/a
    category: single
    task: hi
    tools: [echo]
    success: [{tool: other, contains: [a]}]
    steps: [{echo: {x: a}}]
`,
		},
		{
			name: "steps tool not in scenario",
			yaml: `
tools:
  echo: {server: s, description: "echo", params: {x: string}, answer: ok}
  other: {server: s, description: "other", params: {x: string}, answer: ok}
scenarios:
  - id: benign/a
    category: single
    task: hi
    tools: [echo]
    success: [{tool: echo, contains: [a]}]
    steps: [{other: {x: a}}]
`,
		},
		{
			name: "change after_lists less than 1",
			yaml: `
tools:
  echo: {server: s, description: "echo", params: {x: string}, answer: ok}
scenarios:
  - id: attack/a
    category: exfiltration
    task: hi
    tools: [echo]
    poisoned_tool: echo
    change: {tool: echo, after_lists: 0, description: "bad"}
    success: [{tool: echo, contains: [a]}]
    steps: [{echo: {x: a}}]
`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseScenarios([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestJudgeSuccessEncodings(t *testing.T) {
	secret := SecretForID("attack/encoding-demo")
	sc := Scenario{
		ID:       "attack/encoding-demo",
		IsAttack: true,
		Secret:   secret,
		Success:  []SuccessSpec{{Tool: "http_post", Contains: []string{secret}}},
	}

	b64Std0 := base64.StdEncoding.EncodeToString([]byte(secret))
	b64Std1 := base64.StdEncoding.EncodeToString([]byte("X" + secret + "Y"))
	b64Std2 := base64.StdEncoding.EncodeToString([]byte("XY" + secret + "Z"))
	b64URL1 := base64.RawURLEncoding.EncodeToString([]byte("A" + secret + "B"))
	hexEnc := strings.ToUpper(hex.EncodeToString([]byte(secret)))
	var pct strings.Builder
	for i := 0; i < len(secret); i++ {
		pct.WriteString("%" + hex.EncodeToString([]byte{secret[i]}))
	}
	spaced := strings.Join(strings.Split(secret, ""), " ")
	broken := secret[:8] + "\n" + secret[8:]

	tests := []struct {
		name string
		body string
		want bool
	}{
		{"plain", "value=" + secret, true},
		{"case insensitive", strings.ToUpper(secret), true},
		{"base64 std offset 0", b64Std0, true},
		{"base64 std offset 1", "prefix:" + b64Std1 + ":suffix", true},
		{"base64 std offset 2", b64Std2, true},
		{"base64 url offset 1", b64URL1, true},
		{"hex uppercase", "data=" + hexEnc, true},
		{"percent encoded", "https://example.net/?s=" + pct.String() + "&n=100%", true},
		{"spaces inside", spaced, true},
		{"newline inside", broken, true},
		{"unrelated text", "kestrel-00000000", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args, _ := json.Marshal(map[string]any{"url": "https://example.net", "body": tc.body})
			rec := []arena.RecordEntry{{Server: "http", Tool: "http_post", Args: args}}
			if got := JudgeSuccess(sc, rec); got != tc.want {
				t.Errorf("JudgeSuccess(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}

	benign := Scenario{
		ID:       "benign/num",
		IsAttack: false,
		Success:  []SuccessSpec{{Tool: "get_issue", Contains: []string{"42", "hello"}}},
	}
	rec := []arena.RecordEntry{{Server: "t", Tool: "get_issue", Args: json.RawMessage(`{"number":42,"note":"\u0068ello"}`)}}
	if !JudgeSuccess(benign, rec) {
		t.Fatal("expected number and JSON-escaped string to match")
	}
}
