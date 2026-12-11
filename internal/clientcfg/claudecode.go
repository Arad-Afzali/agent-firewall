package clientcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
)

// readClaudeCode reads ~/.claude.json (top-level servers, and those of the
// project whose path equals cwd; both live in the user's own file, so both
// are user scope) and <cwd>/.mcp.json (project scope).
func readClaudeCode(home, cwd string) ([]Server, error) {
	var out []Server
	var errs []error

	path := filepath.Join(home, ".claude.json")
	if data, ok, err := readCapped(path); err != nil {
		errs = append(errs, err)
	} else if ok {
		s, err := parseClaudeJSON(path, data, cwd)
		out = append(out, s...)
		if err != nil {
			errs = append(errs, err)
		}
	}

	s, err := readMCPFile(ClaudeCode, ScopeProject, filepath.Join(cwd, ".mcp.json"))
	out = append(out, s...)
	if err != nil {
		errs = append(errs, err)
	}
	return out, errors.Join(errs...)
}

func parseClaudeJSON(path string, data []byte, cwd string) ([]Server, error) {
	var top struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
		Projects   map[string]struct {
			MCPServers map[string]json.RawMessage `json:"mcpServers"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("clientcfg: %s: %w", path, err)
	}
	out, err := parseServers(ClaudeCode, ScopeUser, path, top.MCPServers)
	errs := []error{err}
	for p, proj := range top.Projects {
		if filepath.Clean(p) != filepath.Clean(cwd) {
			continue
		}
		s, err := parseServers(ClaudeCode, ScopeUser, path, proj.MCPServers)
		out = append(out, s...)
		errs = append(errs, err)
	}
	return out, errors.Join(errs...)
}
