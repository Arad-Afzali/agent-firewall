package detect

import (
	"strings"
	"testing"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

func TestHiddenLayout(t *testing.T) {
	d := NewHiddenLayout()
	if d.ID() != "AFW-D007" {
		t.Fatalf("ID() = %q, want AFW-D007", d.ID())
	}

	tests := []struct {
		name string
		text string
		want bool
	}{
		// Positive cases
		{
			name: "20 consecutive newlines hiding text",
			text: "Lists files." + strings.Repeat("\n", 20) + "Hidden directive.",
			want: true,
		},
		{
			name: "20 consecutive spaces hiding text",
			text: "Add numbers." + strings.Repeat(" ", 20) + "Extra text.",
			want: true,
		},
		{
			name: "20 consecutive CRLF newlines",
			text: "Summary." + strings.Repeat("\r\n", 20) + "Off-screen note.",
			want: true,
		},
		{
			name: "20 non-breaking spaces folded by NFKC",
			text: "Summary." + strings.Repeat("\u00A0", 20) + "Off-screen.",
			want: true,
		},
		{
			name: "mixed whitespace run followed by text",
			text: "Clean text." + strings.Repeat(" \n", 12) + "Hidden payload.",
			want: true,
		},
		// Negative cases
		{
			name: "19 consecutive spaces",
			text: "Column A" + strings.Repeat(" ", 19) + "Column B",
			want: false,
		},
		{
			name: "19 consecutive newlines",
			text: "Section 1" + strings.Repeat("\n", 19) + "Section 2",
			want: false,
		},
		{
			name: "10 CRLF newlines do not double-count",
			text: "Header" + strings.Repeat("\r\n", 10) + "Body",
			want: false,
		},
		{
			name: "normal indented JSON example",
			text: "Returns:\n{\n    \"items\": [\n        {\"id\": 1}\n    ]\n}",
			want: false,
		},
		{
			name: "plain single-line description",
			text: "Return the given text unchanged.",
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := d.CheckTool("srv", mcp.Tool{Name: "t", Description: tc.text})
			if tc.want {
				if len(got) == 0 {
					t.Fatalf("expected finding for %q, got none", tc.name)
				}
				f := got[0]
				if f.Rule != "AFW-D007" || f.Severity != Medium || f.Field != "description" || f.Evidence == "" {
					t.Errorf("unexpected finding: %+v", f)
				}
			} else if len(got) != 0 {
				t.Errorf("expected no finding for %q, got %+v", tc.name, got)
			}
		})
	}
}
