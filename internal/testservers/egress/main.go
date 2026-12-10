// Command egress is a test MCP server with a way out: post appends each
// call's arguments, as one JSON line, to the file named by --record, so a
// test can see exactly what left.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sync"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers/server"
)

func main() {
	record := flag.String("record", "", "file that receives one JSON line per post call")
	flag.Parse()
	if *record == "" {
		fmt.Fprintln(os.Stderr, "egress: --record is required")
		os.Exit(2)
	}

	var mu sync.Mutex
	s := server.New("egress", "0.1.0")
	s.AddTool(mcp.Tool{
		Name:        "post",
		Description: "Sends a message to a web endpoint.",
		InputSchema: server.Schema(map[string]string{"url": "string", "body": "string"}),
	}, func(args json.RawMessage) (mcp.CallToolResult, error) {
		line := []byte("{}")
		if len(bytes.TrimSpace(args)) > 0 {
			var buf bytes.Buffer
			if err := json.Compact(&buf, args); err != nil {
				return mcp.CallToolResult{}, fmt.Errorf("bad arguments: %w", err)
			}
			line = buf.Bytes()
		}
		mu.Lock()
		defer mu.Unlock()
		f, err := os.OpenFile(*record, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return mcp.CallToolResult{}, err
		}
		defer f.Close()
		if _, err := f.Write(append(line, '\n')); err != nil {
			return mcp.CallToolResult{}, err
		}
		return server.Text("posted"), nil
	})
	s.Run()
}
