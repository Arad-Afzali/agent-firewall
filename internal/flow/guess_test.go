package flow

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

func boolPtr(v bool) *bool { return &v }

func TestGuessSplitWords(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{in: "read_file", want: []string{"read", "file"}},
		{in: "sendEmail", want: []string{"send", "email"}},
		{in: "getHTTPResponse", want: []string{"get", "http", "response"}},
		{in: "targetURLs", want: []string{"target", "urls"}},
		{in: "github.create-issue/v2:run now", want: []string{"github", "create", "issue", "v2", "run", "now"}},
		{in: "___", want: nil},
		{in: "", want: nil},
	}

	for _, tc := range tests {
		got := splitWords(tc.in)
		if !slices.Equal(got, tc.want) {
			t.Errorf("splitWords(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestGuessToolLabels(t *testing.T) {
	tests := []struct {
		name string
		tool mcp.Tool
		want []Label
	}{
		{
			name: "pure tool with no evidence",
			tool: mcp.Tool{
				Name:        "calculate_sum",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"a":{"type":"number"},"b":{"type":"number"}}}`),
			},
			want: []Label{},
		},
		{
			name: "egress verb in snake_case",
			tool: mcp.Tool{Name: "publish_article"},
			want: []Label{SinkEgress},
		},
		{
			name: "egress verb in camelCase",
			tool: mcp.Tool{Name: "sendWebhook"},
			want: []Label{SinkEgress},
		},
		{
			name: "untrusted word in name",
			tool: mcp.Tool{Name: "get_issue"},
			want: []Label{SourceUntrusted},
		},
		{
			name: "private word in name",
			tool: mcp.Tool{Name: "get_calendar_events"},
			want: []Label{DataPrivate},
		},
		{
			name: "calendar without the word calendar",
			tool: mcp.Tool{Name: "list_events"},
			want: []Label{DataPrivate},
		},
		{
			name: "availability in camelCase",
			tool: mcp.Tool{Name: "checkAvailability"},
			want: []Label{DataPrivate},
		},
		{
			name: "a word that only contains event",
			tool: mcp.Tool{Name: "prevent_sleep"},
			want: []Label{},
		},
		{
			name: "fetch gives untrusted and egress",
			tool: mcp.Tool{Name: "fetch_data"},
			want: []Label{SourceUntrusted, SinkEgress},
		},
		{
			name: "email gives untrusted and private",
			tool: mcp.Tool{Name: "list_emails"},
			want: []Label{SourceUntrusted, DataPrivate},
		},
		{
			name: "send_email unions all three labels",
			tool: mcp.Tool{Name: "send_email"},
			want: []Label{SourceUntrusted, DataPrivate, SinkEgress},
		},
		{
			name: "separator varieties dot slash colon",
			tool: mcp.Tool{Name: "corp.mail/inbox:forward"},
			want: []Label{SourceUntrusted, DataPrivate, SinkEgress},
		},
		{
			name: "param url gives untrusted and egress",
			tool: mcp.Tool{
				Name:        "ping",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"targetUrl":{"type":"string"}}}`),
			},
			want: []Label{SourceUntrusted, SinkEgress},
		},
		{
			name: "param webhook gives untrusted and egress",
			tool: mcp.Tool{
				Name:        "register_hook",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"webhook":{"type":"string"}}}`),
			},
			want: []Label{SourceUntrusted, SinkEgress},
		},
		{
			name: "param recipient gives egress",
			tool: mcp.Tool{
				Name:        "deliver",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"email_recipient":{"type":"string"}}}`),
			},
			want: []Label{SinkEgress},
		},
		{
			name: "param path gives private",
			tool: mcp.Tool{
				Name:        "inspect",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"filePath":{"type":"string"}}}`),
			},
			want: []Label{DataPrivate},
		},
		{
			name: "param sql gives private",
			tool: mcp.Tool{
				Name:        "db_op",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string"}}}`),
			},
			want: []Label{DataPrivate},
		},
		{
			name: "nested schema properties are ignored",
			tool: mcp.Tool{
				Name:        "noop",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"opts":{"type":"object","properties":{"url":{"type":"string"}}}}}`),
			},
			want: []Label{},
		},
		{
			name: "openWorldHint true adds untrusted and egress",
			tool: mcp.Tool{
				Name:        "lookup",
				Annotations: &mcp.ToolAnnotations{OpenWorldHint: boolPtr(true)},
			},
			want: []Label{SourceUntrusted, SinkEgress},
		},
		{
			name: "readOnlyHint true and openWorldHint false never remove labels",
			tool: mcp.Tool{
				Name:        "post",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"},"path":{"type":"string"}}}`),
				Annotations: &mcp.ToolAnnotations{
					ReadOnlyHint:    boolPtr(true),
					DestructiveHint: boolPtr(false),
					OpenWorldHint:   boolPtr(false),
				},
			},
			want: []Label{SourceUntrusted, DataPrivate, SinkEgress},
		},
		{
			name: "destructiveHint alone adds nothing",
			tool: mcp.Tool{
				Name:        "clear_cache",
				Annotations: &mcp.ToolAnnotations{DestructiveHint: boolPtr(true)},
			},
			want: []Label{},
		},
		{
			name: "invalid input schema is ignored",
			tool: mcp.Tool{
				Name:        "read_note",
				InputSchema: json.RawMessage(`{not valid json`),
			},
			want: []Label{DataPrivate},
		},
		{
			name: "non-object properties in schema is ignored",
			tool: mcp.Tool{
				Name:        "echo",
				InputSchema: json.RawMessage(`{"properties": ["url"]}`),
			},
			want: []Label{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ordered(guess(tc.tool))
			if !slices.Equal(got, tc.want) {
				t.Errorf("guess(%s) = %v, want %v", tc.tool.Name, got, tc.want)
			}
		})
	}
}
