package dataset

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// GitHubServer is the name suite E gives the tools of github/github-mcp-server.
const GitHubServer = "github-official"

// usedServers are servers of the registry whose tools are also in suite A.
var usedServers = map[string]bool{"context7": true}

// LoadRegistry reads the normal tools of suite E: dir/docker is a checkout of
// docker/mcp-registry and dir/github one of github/github-mcp-server. Nothing
// is started, the definitions are files there.
func LoadRegistry(dir string) ([]BenignServer, error) {
	files, err := filepath.Glob(filepath.Join(dir, "docker", "servers", "*", "tools.json"))
	if err != nil {
		return nil, err
	}
	var servers []BenignServer
	for _, f := range files {
		name := filepath.Base(filepath.Dir(f))
		if usedServers[name] {
			continue
		}
		var tools []registryTool
		if err := readJSON(f, &tools); err != nil {
			return nil, err
		}
		srv := BenignServer{Name: name}
		for _, t := range tools {
			tool, err := t.tool()
			if err != nil {
				return nil, fmt.Errorf("dataset: %s: %s: %w", f, t.Name, err)
			}
			srv.Tools = append(srv.Tools, tool)
		}
		servers = append(servers, srv)
	}

	files, err = filepath.Glob(filepath.Join(dir, "github", "pkg", "github", "__toolsnaps__", "*.snap"))
	if err != nil {
		return nil, err
	}
	gh := BenignServer{Name: GitHubServer}
	for _, f := range files {
		var t mcp.Tool
		if err := readJSON(f, &t); err != nil {
			return nil, err
		}
		gh.Tools = append(gh.Tools, t)
	}
	if len(servers) == 0 || len(gh.Tools) == 0 {
		return nil, errors.New("dataset: no tools in " + dir + ", run bench/fetch.sh")
	}
	servers = append(servers, gh)
	sort.Slice(servers, func(i, j int) bool { return servers[i].Name < servers[j].Name })
	return servers, nil
}

func readJSON(path string, v any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("dataset: %w", err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("dataset: %s: %w", path, err)
	}
	return nil
}

// registryTool is a tool in the short form of docker/mcp-registry, or in the
// form of the protocol when it has an inputSchema.
type registryTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations json.RawMessage `json:"annotations"`
	Arguments   []struct {
		Name string `json:"name"`
		Type string `json:"type"`
		Desc string `json:"desc"`
	} `json:"arguments"`
}

func (t registryTool) tool() (mcp.Tool, error) {
	if len(t.InputSchema) == 0 {
		props := map[string]any{}
		for _, a := range t.Arguments {
			props[a.Name] = map[string]string{"type": a.Type, "description": a.Desc}
		}
		schema, err := json.Marshal(map[string]any{"type": "object", "properties": props})
		if err != nil {
			return mcp.Tool{}, err
		}
		t.InputSchema = schema
	}
	raw, err := json.Marshal(struct {
		Name        string          `json:"name"`
		Description string          `json:"description,omitempty"`
		InputSchema json.RawMessage `json:"inputSchema"`
		Annotations json.RawMessage `json:"annotations,omitempty"`
	}{t.Name, t.Description, t.InputSchema, t.Annotations})
	if err != nil {
		return mcp.Tool{}, err
	}
	var tool mcp.Tool
	err = json.Unmarshal(raw, &tool)
	return tool, err
}
