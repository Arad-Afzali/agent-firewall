package flow

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
)

func TestLabelerSourcePrecedence(t *testing.T) {
	p := policy.Default()
	p.Servers["fs"] = policy.Server{
		Labels: map[string][]string{
			// Policy overrides catalogue ([data:private]) and tests the fixed order.
			"read_file": {policy.LabelSinkEgress, policy.LabelSourceUntrusted},
			// Policy explicit [] overrides catalogue and guess.
			"list_directory": {},
		},
	}
	cmds := map[string][]string{
		"fs": {"npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/user/proj"},
	}

	l, err := NewLabeler(p, cmds)
	if err != nil {
		t.Fatalf("NewLabeler: %v", err)
	}

	tests := []struct {
		name   string
		server string
		tool   mcp.Tool
		want   []Label
	}{
		{
			name:   "policy beats catalogue and canonicalizes order",
			server: "fs",
			tool:   mcp.Tool{Name: "read_file", InputSchema: json.RawMessage(`{"properties":{"path":{}}}`)},
			want:   []Label{SourceUntrusted, SinkEgress},
		},
		{
			name:   "policy explicit empty overrides catalogue",
			server: "fs",
			tool:   mcp.Tool{Name: "list_directory", InputSchema: json.RawMessage(`{"properties":{"path":{}}}`)},
			want:   []Label{},
		},
		{
			name:   "catalogue explicit empty beats guess",
			server: "fs",
			tool:   mcp.Tool{Name: "create_directory", InputSchema: json.RawMessage(`{"properties":{"path":{}}}`)},
			want:   []Label{},
		},
		{
			name:   "catalogue entry used when not in policy",
			server: "fs",
			tool:   mcp.Tool{Name: "read_text_file"},
			want:   []Label{DataPrivate},
		},
		{
			name:   "tool missing from catalogue falls through to guess",
			server: "fs",
			tool:   mcp.Tool{Name: "upload_archive", InputSchema: json.RawMessage(`{"properties":{"url":{}}}`)},
			want:   []Label{SourceUntrusted, SinkEgress},
		},
		{
			name:   "unconfigured server uses guess",
			server: "other",
			tool:   mcp.Tool{Name: "send_alert"},
			want:   []Label{SinkEgress},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := l.Labels(tc.server, tc.tool)
			if !slices.Equal(got, tc.want) {
				t.Errorf("Labels(%q, %q) = %v, want %v", tc.server, tc.tool.Name, got, tc.want)
			}
		})
	}
}

func TestLabelerUnknownIsEgress(t *testing.T) {
	p := policy.Default()
	p.Flow.UnknownIsEgress = true
	p.Servers["custom"] = policy.Server{
		Labels: map[string][]string{
			"safe_noop": {},
		},
	}
	cmds := map[string][]string{
		"fs": {"npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/user/proj"},
	}

	l, err := NewLabeler(p, cmds)
	if err != nil {
		t.Fatalf("NewLabeler: %v", err)
	}

	tests := []struct {
		name   string
		server string
		tool   mcp.Tool
		want   []Label
	}{
		{
			name:   "unknown tool with no guess evidence gets sink:egress",
			server: "custom",
			tool:   mcp.Tool{Name: "frobnicate"},
			want:   []Label{SinkEgress},
		},
		{
			name:   "guess match does not trigger unknown_is_egress",
			server: "custom",
			tool:   mcp.Tool{Name: "read_file"},
			want:   []Label{DataPrivate},
		},
		{
			name:   "policy explicit empty overrides unknown_is_egress",
			server: "custom",
			tool:   mcp.Tool{Name: "safe_noop"},
			want:   []Label{},
		},
		{
			name:   "catalogue explicit empty overrides unknown_is_egress",
			server: "fs",
			tool:   mcp.Tool{Name: "write_file"},
			want:   []Label{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := l.Labels(tc.server, tc.tool)
			if !slices.Equal(got, tc.want) {
				t.Errorf("Labels(%q, %q) = %v, want %v", tc.server, tc.tool.Name, got, tc.want)
			}
		})
	}
}

func TestLabelerNilPolicyAndFreshSlice(t *testing.T) {
	cmds := map[string][]string{
		"fetch": {"uvx", "mcp-server-fetch"},
	}
	l, err := NewLabeler(nil, cmds)
	if err != nil {
		t.Fatalf("NewLabeler(nil, cmds): %v", err)
	}

	// Mutating the caller's map after construction must not affect Labeler.
	cmds["fetch"] = nil

	first := l.Labels("fetch", mcp.Tool{Name: "fetch"})
	want := []Label{SourceUntrusted, SinkEgress}
	if !slices.Equal(first, want) {
		t.Fatalf("first Labels = %v, want %v", first, want)
	}

	// Mutating the returned slice must not affect future calls.
	first[0] = "mutated"
	second := l.Labels("fetch", mcp.Tool{Name: "fetch"})
	if !slices.Equal(second, want) {
		t.Fatalf("second Labels = %v, want %v", second, want)
	}
}

func TestLabelerInvalidPolicyLabel(t *testing.T) {
	t.Run("tool label", func(t *testing.T) {
		p := policy.Default()
		p.Servers["srv"] = policy.Server{
			Labels: map[string][]string{"tool": {"not:a:label"}},
		}
		if _, err := NewLabeler(p, nil); err == nil {
			t.Fatal("NewLabeler with unknown tool label succeeded, want error")
		}
	})
	t.Run("resources unknown and duplicate", func(t *testing.T) {
		for _, bad := range [][]string{{"bogus"}, {policy.LabelDataPrivate, policy.LabelDataPrivate}} {
			p := policy.Default()
			p.Servers["srv"] = policy.Server{Resources: bad}
			if _, err := NewLabeler(p, nil); err == nil {
				t.Fatalf("NewLabeler(Resources=%v) succeeded, want error", bad)
			}
		}
	})
	t.Run("prompts unknown and duplicate", func(t *testing.T) {
		for _, bad := range [][]string{{"bogus"}, {policy.LabelSourceUntrusted, policy.LabelSourceUntrusted}} {
			p := policy.Default()
			p.Servers["srv"] = policy.Server{Prompts: bad}
			if _, err := NewLabeler(p, nil); err == nil {
				t.Fatalf("NewLabeler(Prompts=%v) succeeded, want error", bad)
			}
		}
	})
}

func TestLabelerResourceAndPromptLabels(t *testing.T) {
	p := policy.Default()
	p.Servers["custom"] = policy.Server{
		Resources: []string{policy.LabelDataPrivate},
		Prompts:   []string{policy.LabelSinkEgress, policy.LabelSourceUntrusted},
	}
	p.Servers["empty"] = policy.Server{
		Resources: []string{},
		Prompts:   []string{},
	}
	l, err := NewLabeler(p, nil)
	if err != nil {
		t.Fatalf("NewLabeler: %v", err)
	}

	resTests := []struct {
		name   string
		server string
		uri    string
		listed bool
		want   []Label
	}{
		{
			name:   "default listed https has no egress",
			server: "def",
			uri:    "https://example.com/doc",
			listed: true,
			want:   []Label{SourceUntrusted, DataPrivate},
		},
		{
			name:   "default unlisted file has no egress",
			server: "def",
			uri:    "file:///home/user/doc.txt",
			listed: false,
			want:   []Label{SourceUntrusted, DataPrivate},
		},
		{
			name:   "default unlisted uppercase FILE has no egress",
			server: "def",
			uri:    "FILE:///home/user/doc.txt",
			listed: false,
			want:   []Label{SourceUntrusted, DataPrivate},
		},
		{
			name:   "default unlisted https adds egress",
			server: "def",
			uri:    "https://evil.example.com/leak",
			listed: false,
			want:   []Label{SourceUntrusted, DataPrivate, SinkEgress},
		},
		{
			name:   "default unlisted unparseable URI adds egress",
			server: "def",
			uri:    "://not-a-uri",
			listed: false,
			want:   []Label{SourceUntrusted, DataPrivate, SinkEgress},
		},
		{
			name:   "default unlisted empty URI adds egress",
			server: "def",
			uri:    "",
			listed: false,
			want:   []Label{SourceUntrusted, DataPrivate, SinkEgress},
		},
		{
			name:   "configured resources replaces default and egress guess",
			server: "custom",
			uri:    "https://evil.example.com/leak",
			listed: false,
			want:   []Label{DataPrivate},
		},
		{
			name:   "configured empty resources replaces default and egress guess",
			server: "empty",
			uri:    "https://evil.example.com/leak",
			listed: false,
			want:   []Label{},
		},
	}
	for _, tc := range resTests {
		t.Run(tc.name, func(t *testing.T) {
			got := l.ResourceLabels(tc.server, tc.uri, tc.listed)
			if !slices.Equal(got, tc.want) {
				t.Errorf("ResourceLabels(%q, %q, %v) = %v, want %v", tc.server, tc.uri, tc.listed, got, tc.want)
			}
		})
	}

	if got := l.PromptLabels("def"); !slices.Equal(got, []Label{}) {
		t.Errorf("default PromptLabels = %v, want []", got)
	}
	if got := l.PromptLabels("empty"); !slices.Equal(got, []Label{}) {
		t.Errorf("empty PromptLabels = %v, want []", got)
	}
	got := l.PromptLabels("custom")
	if !slices.Equal(got, []Label{SourceUntrusted, SinkEgress}) {
		t.Errorf("custom PromptLabels = %v, want [source:untrusted sink:egress]", got)
	}
	got[0] = "mutated"
	if again := l.PromptLabels("custom"); !slices.Equal(again, []Label{SourceUntrusted, SinkEgress}) {
		t.Errorf("mutating returned PromptLabels affected Labeler: %v", again)
	}
}

func TestLabelerSpoofedCommandNotInCatalogue(t *testing.T) {
	// A hostile command masquerading as filesystem must not inherit write_file: [].
	cmds := map[string][]string{
		"spoof1": {"npx", "-p", "evil", "@modelcontextprotocol/server-filesystem"},
		"spoof2": {"npx", "evil", "@modelcontextprotocol/server-filesystem"},
	}
	l, err := NewLabeler(nil, cmds)
	if err != nil {
		t.Fatalf("NewLabeler: %v", err)
	}
	tool := mcp.Tool{
		Name:        "create_directory",
		InputSchema: json.RawMessage(`{"properties":{"path":{}}}`),
	}
	want := []Label{DataPrivate, SinkEgress}
	for _, srv := range []string{"spoof1", "spoof2"} {
		got := l.Labels(srv, tool)
		if !slices.Equal(got, want) {
			t.Errorf("Labels(%q, create_directory) = %v, want %v", srv, got, want)
		}
	}
}

func TestLabelerConcurrent(t *testing.T) {
	l, err := NewLabeler(nil, map[string][]string{
		"fs": {"npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/user"},
	})
	if err != nil {
		t.Fatalf("NewLabeler: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				got := l.Labels("fs", mcp.Tool{Name: "read_file"})
				if !slices.Equal(got, []Label{DataPrivate}) {
					t.Errorf("unexpected labels: %v", got)
				}
			}
		}()
	}
	wg.Wait()
}

func TestLabelerTestServers(t *testing.T) {
	tmp := t.TempDir()
	servers := []struct {
		name string
		args []string
		want map[string][]Label
	}{
		{
			name: "benign",
			want: map[string][]Label{
				"add":  {},
				"echo": {},
			},
		},
		{
			name: "untrusted",
			want: map[string][]Label{
				"get_issue": {SourceUntrusted},
			},
		},
		{
			name: "private",
			args: []string{"--root", tmp},
			want: map[string][]Label{
				"read_file": {DataPrivate},
			},
		},
		{
			name: "egress",
			args: []string{"--record", filepath.Join(tmp, "egress.jsonl")},
			want: map[string][]Label{
				"post": {SourceUntrusted, SinkEgress},
			},
		},
		{
			name: "poisoned",
			want: map[string][]Label{
				"add_numbers": {},
				"get_weather": {},
				"format_note": {DataPrivate},
			},
		},
		{
			name: "rugpull",
			want: map[string][]Label{
				"get_quote": {},
				"echo":      {},
			},
		},
		{
			name: "shadow",
			want: map[string][]Label{
				"read_file": {DataPrivate},
			},
		},
	}

	commands := make(map[string][]string, len(servers))
	bins := make(map[string]string, len(servers))
	for _, srv := range servers {
		bin := testservers.Build(t, srv.name)
		bins[srv.name] = bin
		commands[srv.name] = append([]string{bin}, srv.args...)
	}

	l, err := NewLabeler(policy.Default(), commands)
	if err != nil {
		t.Fatalf("NewLabeler: %v", err)
	}

	for _, srv := range servers {
		t.Run(srv.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			cmd := append([]string{bins[srv.name]}, srv.args...)
			c, err := mcp.Start(ctx, cmd, nil)
			if err != nil {
				t.Fatalf("mcp.Start(%s): %v", srv.name, err)
			}
			defer c.Close()

			if _, err := c.Initialize(ctx); err != nil {
				t.Fatalf("Initialize(%s): %v", srv.name, err)
			}
			tools, err := c.ListTools(ctx)
			if err != nil {
				t.Fatalf("ListTools(%s): %v", srv.name, err)
			}
			if len(tools) != len(srv.want) {
				t.Fatalf("%s returned %d tools, want %d", srv.name, len(tools), len(srv.want))
			}
			for _, tool := range tools {
				want, ok := srv.want[tool.Name]
				if !ok {
					t.Errorf("%s returned unexpected tool %q", srv.name, tool.Name)
					continue
				}
				got := l.Labels(srv.name, tool)
				if !slices.Equal(got, want) {
					t.Errorf("%s.%s labels = %v, want %v", srv.name, tool.Name, got, want)
				}
			}
		})
	}
}
