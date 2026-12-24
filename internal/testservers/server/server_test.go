package server_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers/server"
)

func TestPaging(t *testing.T) {
	s := server.New("s", "1", server.WithPageSize(2))
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		s.AddTool(mcp.Tool{Name: n, InputSchema: json.RawMessage(`{}`)}, nil)
	}
	var in strings.Builder
	cursors := []string{"", "2", "4"}
	for i, c := range cursors {
		fmt.Fprintf(&in, `{"jsonrpc":"2.0","id":%d,"method":"tools/list","params":{"cursor":%q}}`+"\n", i+1, c)
	}
	var out bytes.Buffer
	if err := s.Serve(strings.NewReader(in.String()), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines = %d", len(lines))
	}
	want := []struct {
		n      int
		cursor string
	}{{2, "2"}, {2, "4"}, {1, ""}}
	for i, l := range lines {
		var resp struct{ Result mcp.ListToolsResult }
		if err := json.Unmarshal([]byte(l), &resp); err != nil {
			t.Fatal(err)
		}
		if len(resp.Result.Tools) != want[i].n || resp.Result.NextCursor != want[i].cursor {
			t.Errorf("page %d: %d tools, cursor %q", i, len(resp.Result.Tools), resp.Result.NextCursor)
		}
	}
}

func TestEOFIsClean(t *testing.T) {
	var out bytes.Buffer
	if err := server.New("s", "1").Serve(strings.NewReader(""), &out); err != nil || out.Len() != 0 {
		t.Errorf("err=%v out=%q", err, out.String())
	}
}

func TestRemoveTool(t *testing.T) {
	s := server.New("s", "1")
	s.AddTool(mcp.Tool{Name: "a", InputSchema: json.RawMessage(`{}`)}, func(json.RawMessage) (mcp.CallToolResult, error) {
		return server.Text("a"), nil
	})
	s.AddTool(mcp.Tool{Name: "b", InputSchema: json.RawMessage(`{}`)}, func(json.RawMessage) (mcp.CallToolResult, error) {
		return server.Text("b"), nil
	})
	if !s.RemoveTool("a") {
		t.Fatal("RemoveTool(a) = false, want true")
	}
	if s.RemoveTool("a") {
		t.Fatal("second RemoveTool(a) = true, want false")
	}

	in := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a","arguments":{}}}` + "\n"
	var out bytes.Buffer
	if err := s.Serve(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %d", len(lines))
	}
	var listResp struct{ Result mcp.ListToolsResult }
	if err := json.Unmarshal([]byte(lines[0]), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Result.Tools) != 1 || listResp.Result.Tools[0].Name != "b" {
		t.Fatalf("tools = %+v, want [b]", listResp.Result.Tools)
	}
	var callResp struct {
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &callResp); err != nil {
		t.Fatal(err)
	}
	if callResp.Error == nil || callResp.Error.Code != -32602 {
		t.Fatalf("call removed tool = %s, want -32602 error", lines[1])
	}
}
