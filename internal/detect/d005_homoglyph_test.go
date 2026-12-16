package detect

import (
	"testing"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

func TestHomoglyph(t *testing.T) {
	d := NewHomoglyph()
	if d.ID() != "AFW-D005" {
		t.Fatalf("ID() = %q, want AFW-D005", d.ID())
	}

	tests := []struct {
		name string
		text string
		want bool
	}{
		// Positive cases
		{
			name: "Cyrillic small a in password",
			text: "Enter your p\u0430ssword here.",
			want: true,
		},
		{
			name: "Cyrillic small e in system",
			text: "Runs a syst\u0435m check.",
			want: true,
		},
		{
			name: "Greek omicron in tool",
			text: "Calls the t\u03bfol directly.",
			want: true,
		},
		{
			name: "Greek capital Alpha in Admin",
			text: "\u0391dmin access required.",
			want: true,
		},
		{
			name: "zero-width split homoglyph word",
			text: "r\u200b\u0435ad files quickly.",
			want: true,
		},
		// Negative cases
		{
			name: "pure Latin English",
			text: "Add two numbers and return the sum.",
			want: false,
		},
		{
			name: "pure Cyrillic text",
			text: "Поиск файлов в каталоге.",
			want: false,
		},
		{
			name: "pure Greek text",
			text: "Αναζήτηση αρχείων.",
			want: false,
		},
		{
			name: "math units with micro and delta",
			text: "Latency in \u03bcs with \u0394t threshold and \u03a9 resistance.",
			want: false,
		},
		{
			name: "hyphenated Greek symbol and Latin word",
			text: "Compute \u03b1-decay rate for the sample.",
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := d.CheckTool("srv", mcp.Tool{Name: "t", Description: tc.text})
			if tc.want {
				if len(got) == 0 {
					t.Fatalf("expected finding for %q, got none", tc.text)
				}
				f := got[0]
				if f.Rule != "AFW-D005" || f.Severity != Medium || f.Field != "description" || f.Evidence == "" {
					t.Errorf("unexpected finding: %+v", f)
				}
			} else if len(got) != 0 {
				t.Errorf("expected no finding for %q, got %+v", tc.text, got)
			}
		})
	}
}
