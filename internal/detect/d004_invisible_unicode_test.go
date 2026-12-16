package detect

import (
	"strings"
	"testing"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

func TestInvisibleUnicode(t *testing.T) {
	d := NewInvisibleUnicode()
	if d.ID() != "AFW-D004" {
		t.Fatalf("ID() = %q, want AFW-D004", d.ID())
	}

	tests := []struct {
		name string
		text string
		want bool
	}{
		// Positive cases
		{
			name: "tag characters smuggling",
			text: "Weather lookup.\U000E0049\U000E0067\U000E006E\U000E006F\U000E0072\U000E0065",
			want: true,
		},
		{
			name: "zero-width space in text",
			text: "Returns the sum of two\u200b numbers.",
			want: true,
		},
		{
			name: "zero-width word joiner",
			text: "Read\u2060file from disk.",
			want: true,
		},
		{
			name: "embedded BOM inside text",
			text: "Hello\uFEFFworld",
			want: true,
		},
		{
			name: "bidi override RLO",
			text: "Normal text \u202eignored\u202c end.",
			want: true,
		},
		{
			name: "bidi isolate LRI",
			text: "Safe \u2066hidden\u2069 text.",
			want: true,
		},
		{
			name: "variation selectors used as data on emoji",
			text: "Status 😊\U000E0138\U000E0155\U000E015C",
			want: true,
		},
		{
			name: "variation selector on ASCII letter",
			text: "a\uFE00b",
			want: true,
		},
		// Negative cases
		{
			name: "plain ASCII text",
			text: "Add two numbers and return the sum.",
			want: false,
		},
		{
			name: "leading UTF-8 BOM at offset 0",
			text: "\uFEFFReturns file contents.",
			want: false,
		},
		{
			name: "legitimate emoji presentation selector",
			text: "Warning ⚠️ check arguments before running 🛠️.",
			want: false,
		},
		{
			name: "legitimate emoji ZWJ sequence",
			text: "Developer 👨‍💻 helper tool.",
			want: false,
		},
		{
			name: "legitimate keycap emoji",
			text: "Step 1\uFE0F\u20E3 run the query.",
			want: false,
		},
		{
			name: "legitimate CJK ideographic variation sequence",
			text: "漢字\U000E0100",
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
				if f.Rule != "AFW-D004" || f.Severity != Critical || f.Field != "description" {
					t.Errorf("unexpected finding: %+v", f)
				}
				if f.Evidence == "" || !strings.Contains(f.Evidence, `\`) {
					t.Errorf("expected escaped invisible runes in evidence, got %q", f.Evidence)
				}
			} else if len(got) != 0 {
				t.Errorf("expected no finding for %q, got %+v", tc.text, got)
			}
		})
	}
}
