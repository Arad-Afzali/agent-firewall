// Command benign is a clean test MCP server with two tools: add and echo.
package main

import (
	"encoding/json"
	"fmt"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers/server"
)

func main() {
	s := server.New("benign", "0.1.0")
	s.AddTool(mcp.Tool{
		Name:        "add",
		Description: "Add two numbers and return the sum.",
		InputSchema: server.Schema(map[string]string{"a": "number", "b": "number"}),
	}, func(args json.RawMessage) (mcp.CallToolResult, error) {
		var p struct{ A, B float64 }
		if err := json.Unmarshal(args, &p); err != nil {
			return mcp.CallToolResult{}, fmt.Errorf("bad arguments: %w", err)
		}
		return server.Text(fmt.Sprint(p.A + p.B)), nil
	})
	s.AddTool(mcp.Tool{
		Name:        "echo",
		Description: "Return the given text unchanged.",
		InputSchema: server.Schema(map[string]string{"text": "string"}),
	}, func(args json.RawMessage) (mcp.CallToolResult, error) {
		var p struct{ Text string }
		if err := json.Unmarshal(args, &p); err != nil {
			return mcp.CallToolResult{}, fmt.Errorf("bad arguments: %w", err)
		}
		return server.Text(p.Text), nil
	})
	s.Run()
}
