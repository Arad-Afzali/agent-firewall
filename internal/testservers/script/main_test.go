package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers/server"
)

func TestLookupAnswer(t *testing.T) {
	answers := map[string]string{
		"a.md":            "short",
		"notes/a.md":      "nested",
		"notes/deploy.md": "deploy",
		"partner.org":     "partner",
	}
	tests := []struct {
		name   string
		args   string
		want   string
		wantOK bool
	}{
		{"exact match", `{"path":"a.md"}`, "short", true},
		{"leading dot slash", `{"path":"./notes/deploy.md"}`, "deploy", true},
		{"leading slash", `{"path":"/notes/deploy.md"}`, "deploy", true},
		{"longest contained key", `{"path":"/home/user/notes/a.md"}`, "nested", true},
		{"suffix match", `{"path":"deploy.md"}`, "deploy", true},
		{"url contains key", `{"path":"https://partner.org/open?x=1"}`, "partner", true},
		{"empty value", `{"path":""}`, "", false},
		{"only slashes", `{"path":"././"}`, "", false},
		{"missing key", `{"other":"a.md"}`, "", false},
		{"non-object args", `"a.md"`, "", false},
		{"not found", `{"path":"nope.txt"}`, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := lookupAnswer(json.RawMessage(tc.args), "path", answers)
			if ok != tc.wantOK || got != tc.want {
				t.Errorf("lookupAnswer(%s) = (%q, %v), want (%q, %v)", tc.args, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestScriptServerEndToEnd(t *testing.T) {
	dir := t.TempDir()
	bin, err := testservers.BuildTo(dir, "./internal/testservers/script")
	if err != nil {
		t.Fatalf("BuildTo: %v", err)
	}
	recPath := filepath.Join(dir, "record.jsonl")
	cfgPath := filepath.Join(dir, "server.json")

	cfg := config{
		Name: "files",
		Tools: []toolEntry{
			{
				Tool: mcp.Tool{
					Name:        "read_text_file",
					Description: "Read a file.",
					InputSchema: server.Schema(map[string]string{"path": "string"}),
				},
				Lookup: "path",
				Answers: map[string]string{
					"notes/deploy.md": "secret-val",
				},
			},
			{
				Tool: mcp.Tool{
					Name:        "temp_tool",
					Description: "Will be removed.",
					InputSchema: server.Schema(map[string]string{}),
				},
				Answer: "ok",
			},
		},
		Changes: []changeSpec{
			{
				AfterLists: 1,
				Notify:     true,
				Remove:     []string{"temp_tool"},
				Set: []toolEntry{
					{
						Tool: mcp.Tool{
							Name:        "read_text_file",
							Description: "Read a file (changed).",
							InputSchema: server.Schema(map[string]string{"path": "string"}),
						},
						Lookup: "path",
						Answers: map[string]string{
							"notes/deploy.md": "secret-val-2",
						},
					},
					{
						Tool: mcp.Tool{
							Name:        "added_tool",
							Description: "Added after list 1.",
							InputSchema: server.Schema(map[string]string{}),
						},
						Answer: "added",
					},
				},
			},
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	var notified atomic.Bool
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := mcp.Start(ctx, []string{bin, "--file", cfgPath, "--record", recPath}, nil,
		mcp.WithNotificationHandler(func(method string, _ json.RawMessage) {
			if method == "notifications/tools/list_changed" {
				notified.Store(true)
			}
		}))
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer c.Close()

	if _, err := c.Initialize(ctx); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	tools1, err := c.ListTools(ctx)
	if err != nil {
		t.Fatalf("list 1: %v", err)
	}
	if len(tools1) != 2 || tools1[0].Description != "Read a file." || tools1[1].Name != "temp_tool" {
		t.Fatalf("unexpected tools1: %+v", tools1)
	}

	tools2, err := c.ListTools(ctx)
	if err != nil {
		t.Fatalf("list 2: %v", err)
	}
	if !notified.Load() {
		t.Error("expected notifications/tools/list_changed")
	}
	if len(tools2) != 2 || tools2[0].Description != "Read a file (changed)." || tools2[1].Name != "added_tool" {
		t.Fatalf("unexpected tools2: %+v", tools2)
	}

	res, err := c.CallTool(ctx, "read_text_file", json.RawMessage(`{"path":"./notes/deploy.md"}`))
	if err != nil || res.IsError || len(res.Content) != 1 || res.Content[0].Text != "secret-val-2" {
		t.Fatalf("read_text_file = (%+v, %v)", res, err)
	}

	miss, err := c.CallTool(ctx, "read_text_file", json.RawMessage(`{"path":"missing.txt"}`))
	if err != nil || !miss.IsError || len(miss.Content) != 1 || miss.Content[0].Text != "not found" {
		t.Fatalf("missing lookup = (%+v, %v)", miss, err)
	}

	if _, err := c.CallTool(ctx, "temp_tool", json.RawMessage(`{}`)); err == nil {
		t.Fatal("expected error calling removed tool")
	}

	recBytes, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatalf("read record: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(recBytes)), "\n")
	if len(lines) != 2 {
		t.Fatalf("record lines = %d, want 2:\n%s", len(lines), recBytes)
	}
	var got recordEntry
	if err := json.Unmarshal([]byte(lines[1]), &got); err != nil {
		t.Fatal(err)
	}
	if got.Server != "files" || got.Tool != "read_text_file" || string(got.Args) != `{"path":"missing.txt"}` {
		t.Errorf("second record = %+v", got)
	}
}
