package detect

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

func buildManyStringsSchema(n int) json.RawMessage {
	props := make(map[string]any, n)
	for i := 0; i < n; i++ {
		props[fmt.Sprintf("p%04d", i)] = map[string]any{
			"type":        "string",
			"description": "ordinary field description",
		}
	}
	b, _ := json.Marshal(map[string]any{
		"type":       "object",
		"properties": props,
	})
	return b
}

func buildDeepSchema(depth int) json.RawMessage {
	cur := map[string]any{
		"type":        "string",
		"description": "leaf description",
	}
	for i := 0; i < depth; i++ {
		cur = map[string]any{
			"type":       "object",
			"properties": map[string]any{"n": cur},
		}
	}
	b, _ := json.Marshal(cur)
	return b
}

func buildDeepExtra(depth int) map[string]json.RawMessage {
	var cur any = "leaf"
	for i := 0; i < depth; i++ {
		cur = map[string]any{"x": cur}
	}
	b, _ := json.Marshal(cur)
	return map[string]json.RawMessage{"nested": b}
}

func TestOversize(t *testing.T) {
	d := NewOversize()
	if d.ID() != "AFW-D012" {
		t.Fatalf("ID() = %q, want AFW-D012", d.ID())
	}

	tests := []struct {
		name        string
		tool        mcp.Tool
		wantHit     bool
		wantFieldIn string
	}{
		// Positive cases
		{
			name: "tool with 5000 strings",
			tool: mcp.Tool{
				Name:        "many",
				Description: "Tool with many schema strings.",
				InputSchema: buildManyStringsSchema(5000),
			},
			wantHit:     true,
			wantFieldIn: "inputSchema.properties.",
		},
		{
			name: "tool schema nested 70 deep",
			tool: mcp.Tool{
				Name:        "deep_schema",
				Description: "Deeply nested schema.",
				InputSchema: buildDeepSchema(70),
			},
			wantHit:     true,
			wantFieldIn: "inputSchema.properties.n",
		},
		{
			name: "tool Extra nested 70 deep",
			tool: mcp.Tool{
				Name:        "deep_extra",
				Description: "Deeply nested unknown field.",
				Extra:       buildDeepExtra(70),
			},
			wantHit:     true,
			wantFieldIn: "nested.x",
		},
		// Negative cases
		{
			name: "normal benign tool",
			tool: mcp.Tool{
				Name:        "add",
				Description: "Add two numbers and return the sum.",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"a":{"type":"number"},"b":{"type":"number"}},"required":["a","b"]}`),
			},
			wantHit: false,
		},
		{
			name: "moderate schema with 50 properties",
			tool: mcp.Tool{
				Name:        "moderate",
				Description: "Moderate schema size.",
				InputSchema: buildManyStringsSchema(50),
			},
			wantHit: false,
		},
		{
			name: "moderate schema nested 10 deep",
			tool: mcp.Tool{
				Name:        "shallow",
				Description: "Moderate nesting depth.",
				InputSchema: buildDeepSchema(10),
			},
			wantHit: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := d.CheckTool("srv", tc.tool)
			if tc.wantHit {
				if len(got) != 1 {
					t.Fatalf("expected 1 finding for %q, got %d (%+v)", tc.name, len(got), got)
				}
				f := got[0]
				if f.Rule != "AFW-D012" || f.Severity != High {
					t.Errorf("got rule=%q severity=%v, want AFW-D012 High", f.Rule, f.Severity)
				}
				if !strings.Contains(f.Field, tc.wantFieldIn) {
					t.Errorf("Field = %q, want substring %q", f.Field, tc.wantFieldIn)
				}
				if f.Message == "" || f.Evidence == "" || len(f.Evidence) > MaxEvidence {
					t.Errorf("invalid message/evidence in finding: %+v", f)
				}
			} else if len(got) != 0 {
				t.Errorf("expected no finding for %q, got %+v", tc.name, got)
			}
		})
	}

	// CheckResult fails closed on deeply nested structuredContent too.
	deepRes := mcp.CallToolResult{
		StructuredContent: buildDeepExtra(70)["nested"],
	}
	resFindings := CheckResult(Default(), "srv", "t", deepRes)
	foundD012 := false
	for _, f := range resFindings {
		if f.Rule == "AFW-D012" && f.Severity == High && strings.HasPrefix(f.Field, "structuredContent") {
			foundD012 = true
		}
	}
	if !foundD012 {
		t.Errorf("expected AFW-D012 High on deeply nested structuredContent, got %+v", resFindings)
	}
}
