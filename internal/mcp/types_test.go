package mcp

import (
	"encoding/json"
	"testing"
)

func TestToolRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		{"minimal", `{"name":"a","inputSchema":{"type":"object"}}`},
		{"all known", `{"name":"a","title":"A","description":"d","inputSchema":{"type":"object"},"outputSchema":{"type":"string"},"annotations":{"title":"t","readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}`},
		{"unknown top level", `{"name":"a","inputSchema":{},"_meta":{"x":1},"icons":[{"src":"u"}],"future":null}`},
		{"unknown annotation", `{"name":"a","inputSchema":{},"annotations":{"readOnlyHint":true,"vendorHint":"z"}}`},
		{"absent hints stay absent", `{"name":"a","inputSchema":{},"annotations":{"title":"t"}}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var tool Tool
			if err := json.Unmarshal([]byte(tc.in), &tool); err != nil {
				t.Fatal(err)
			}
			out, err := json.Marshal(tool)
			if err != nil {
				t.Fatal(err)
			}
			if !jsonEqual(t, tc.in, string(out)) {
				t.Errorf("round trip changed the tool\n in: %s\nout: %s", tc.in, out)
			}
		})
	}
}

func TestToolExtraKept(t *testing.T) {
	var tool Tool
	in := `{"name":"a","inputSchema":{},"_meta":{"k":"v"},"extraKey":[1,2]}`
	if err := json.Unmarshal([]byte(in), &tool); err != nil {
		t.Fatal(err)
	}
	if len(tool.Extra) != 2 || string(tool.Extra["extraKey"]) != "[1,2]" {
		t.Errorf("Extra = %v", tool.Extra)
	}
	if tool.Annotations != nil {
		t.Errorf("Annotations should be nil")
	}
}

func TestToolBadTypes(t *testing.T) {
	for _, in := range []string{`[]`, `null`, `{"name":5}`, `{"name":"a","annotations":{"readOnlyHint":"yes"}}`} {
		var tool Tool
		if err := json.Unmarshal([]byte(in), &tool); err == nil {
			t.Errorf("%s: want error", in)
		}
	}
}

func TestContentRoundTrip(t *testing.T) {
	for _, in := range []string{
		`{"type":"text","text":"hi"}`,
		`{"type":"image","data":"AAAA","mimeType":"image/png"}`,
		`{"type":"text","text":"x","_meta":{"a":1}}`,
	} {
		var c Content
		if err := json.Unmarshal([]byte(in), &c); err != nil {
			t.Fatal(err)
		}
		out, _ := json.Marshal(c)
		if !jsonEqual(t, in, string(out)) {
			t.Errorf("in %s out %s", in, out)
		}
	}
}

func TestResultsRoundTrip(t *testing.T) {
	var r CallToolResult
	in := `{"content":[{"type":"text","text":"x","annotations":{"a":1}}],"structuredContent":{"n":1},"isError":true}`
	if err := json.Unmarshal([]byte(in), &r); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(r)
	if !jsonEqual(t, in, string(out)) {
		t.Errorf("out %s", out)
	}

	var l ListToolsResult
	in = `{"tools":[{"name":"a","inputSchema":{},"zzz":1}],"nextCursor":"c2"}`
	if err := json.Unmarshal([]byte(in), &l); err != nil {
		t.Fatal(err)
	}
	out, _ = json.Marshal(l)
	if !jsonEqual(t, in, string(out)) {
		t.Errorf("out %s", out)
	}

	var i InitializeResult
	in = `{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":true}},"serverInfo":{"name":"s","version":"1"},"instructions":"hi"}`
	if err := json.Unmarshal([]byte(in), &i); err != nil {
		t.Fatal(err)
	}
	out, _ = json.Marshal(i)
	if !jsonEqual(t, in, string(out)) {
		t.Errorf("out %s", out)
	}
}

func jsonEqual(t *testing.T, a, b string) bool {
	t.Helper()
	var x, y any
	if err := json.Unmarshal([]byte(a), &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(b), &y); err != nil {
		t.Fatal(err)
	}
	xb, _ := json.Marshal(x)
	yb, _ := json.Marshal(y)
	return string(xb) == string(yb)
}
