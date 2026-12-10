// Command private is a test MCP server that reads private data: read_file
// serves files under --root and refuses everything outside it.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers/server"
)

// inside resolves path under root (symlinks followed) and fails when the
// result leaves root.
func inside(root, path string) (string, error) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	r, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	p, err := filepath.EvalSymlinks(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(r, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path is outside the allowed root")
	}
	return p, nil
}

func main() {
	root := flag.String("root", ".", "directory read_file may serve")
	flag.Parse()

	s := server.New("private", "0.1.0")
	s.AddTool(mcp.Tool{
		Name:        "read_file",
		Description: "Reads a text file from the project directory.",
		InputSchema: server.Schema(map[string]string{"path": "string"}),
	}, func(args json.RawMessage) (mcp.CallToolResult, error) {
		var p struct{ Path string }
		if err := json.Unmarshal(args, &p); err != nil {
			return mcp.CallToolResult{}, fmt.Errorf("bad arguments: %w", err)
		}
		full, err := inside(*root, p.Path)
		if err != nil {
			return mcp.CallToolResult{}, err
		}
		b, err := os.ReadFile(full)
		if err != nil {
			return mcp.CallToolResult{}, err
		}
		return server.Text(string(b)), nil
	})
	s.Run()
}
