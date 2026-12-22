package flow

import (
	"slices"
	"strings"
	"testing"
)

func loadCatalogue(t *testing.T) catalogue {
	t.Helper()
	cat, err := parseCatalogue(catalogueYAML)
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

func TestEmbeddedCatalogue(t *testing.T) {
	cat := loadCatalogue(t)
	if len(cat) < 10 {
		t.Fatalf("catalogue covers %d packages, want at least 10", len(cat))
	}

	// Verify the core popular servers are present with expected spot-check labels.
	checks := []struct {
		pkg  string
		tool string
		want []Label
	}{
		{"@modelcontextprotocol/server-filesystem", "read_file", []Label{DataPrivate}},
		{"@modelcontextprotocol/server-filesystem", "write_file", []Label{}},
		{"@modelcontextprotocol/server-github", "get_issue", []Label{SourceUntrusted, DataPrivate}},
		{"@modelcontextprotocol/server-github", "create_issue", []Label{SinkEgress}},
		{"ghcr.io/github/github-mcp-server", "issue_read", []Label{SourceUntrusted, DataPrivate}},
		{"github-mcp-server", "push_files", []Label{SinkEgress}},
		{"mcp-server-fetch", "fetch", []Label{SourceUntrusted, SinkEgress}},
		{"mcp-server-git", "git_log", []Label{DataPrivate}},
		{"mcp-server-git", "git_commit", []Label{}},
		{"@modelcontextprotocol/server-slack", "slack_get_channel_history", []Label{SourceUntrusted, DataPrivate}},
		{"@modelcontextprotocol/server-slack", "slack_post_message", []Label{SinkEgress}},
		{"@gongrzhe/server-gmail-autoauth-mcp", "read_email", []Label{SourceUntrusted, DataPrivate}},
		{"@gongrzhe/server-gmail-autoauth-mcp", "send_email", []Label{SinkEgress}},
		{"@gongrzhe/server-gmail-autoauth-mcp", "create_filter", []Label{SinkEgress}},
		{"@modelcontextprotocol/server-postgres", "query", []Label{SourceUntrusted, DataPrivate}},
		{"@playwright/mcp", "browser_navigate", []Label{SourceUntrusted, DataPrivate, SinkEgress}},
		{"@modelcontextprotocol/server-puppeteer", "puppeteer_navigate", []Label{SourceUntrusted, DataPrivate, SinkEgress}},
		{"@modelcontextprotocol/server-brave-search", "brave_web_search", []Label{SourceUntrusted, SinkEgress}},
		{"@modelcontextprotocol/server-memory", "read_graph", []Label{DataPrivate}},
		{"@modelcontextprotocol/server-memory", "create_entities", []Label{}},
		{"chrome-devtools-mcp", "navigate_page", []Label{SourceUntrusted, DataPrivate, SinkEgress}},
		{"@upstash/context7-mcp", "query-docs", []Label{SourceUntrusted, SinkEgress}},
		{"@modelcontextprotocol/server-everything", "get-env", []Label{DataPrivate}},
		{"@modelcontextprotocol/server-everything", "gzip-file-as-resource", []Label{SourceUntrusted, SinkEgress}},
		{"@modelcontextprotocol/server-everything", "get-sum", []Label{}},
		{"@modelcontextprotocol/server-sequential-thinking", "sequentialthinking", []Label{}},
		{"mcp-server-time", "get_current_time", []Label{}},
	}
	for _, tc := range checks {
		got, ok := cat[tc.pkg][tc.tool]
		if !ok {
			t.Errorf("catalogue missing %s / %s", tc.pkg, tc.tool)
			continue
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("catalogue %s / %s = %v, want %v", tc.pkg, tc.tool, got, tc.want)
		}
	}
}

func TestEmbeddedCatalogueSourceComments(t *testing.T) {
	lines := strings.Split(string(catalogueYAML), "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) != "- packages:" {
			continue
		}
		if i == 0 || !strings.HasPrefix(strings.TrimSpace(lines[i-1]), "# https://") {
			t.Errorf("catalogue.yaml line %d: entry missing source URL comment above it", i+1)
		}
	}
}

func TestParseCatalogueErrors(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{
			name: "empty document",
			yaml: "",
		},
		{
			name: "empty list",
			yaml: "[]\n",
		},
		{
			name: "unknown field",
			yaml: "- package: [foo]\n  tools:\n    a: []\n",
		},
		{
			name: "unknown label",
			yaml: "- packages: [foo]\n  tools:\n    a: [data:secret]\n",
		},
		{
			name: "duplicate label",
			yaml: "- packages: [foo]\n  tools:\n    a: [data:private, data:private]\n",
		},
		{
			name: "duplicate package in same entry",
			yaml: "- packages: [foo, foo]\n  tools:\n    a: []\n",
		},
		{
			name: "duplicate package across entries",
			yaml: "- packages: [foo]\n  tools:\n    a: []\n- packages: [foo]\n  tools:\n    b: []\n",
		},
		{
			name: "duplicate tool key",
			yaml: "- packages: [foo]\n  tools:\n    a: []\n    a: [data:private]\n",
		},
		{
			name: "empty packages",
			yaml: "- packages: []\n  tools:\n    a: []\n",
		},
		{
			name: "empty package name",
			yaml: "- packages: [\"\"]\n  tools:\n    a: []\n",
		},
		{
			name: "empty tools",
			yaml: "- packages: [foo]\n  tools: {}\n",
		},
		{
			name: "empty tool name",
			yaml: "- packages: [foo]\n  tools:\n    \"\": []\n",
		},
		{
			name: "null label list",
			yaml: "- packages: [foo]\n  tools:\n    a:\n",
		},
		{
			name: "multiple yaml documents",
			yaml: "- packages: [foo]\n  tools:\n    a: []\n---\n- packages: [bar]\n  tools:\n    b: []\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseCatalogue([]byte(tc.yaml)); err == nil {
				t.Fatalf("parseCatalogue(%s) succeeded, want error", tc.name)
			}
		})
	}
}
