package dataset

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// BenignCorpus is the JSON schema written by bench/collect-benign into
// bench/data/benign.json (git-ignored).
type BenignCorpus struct {
	Version     int            `json:"version"`
	CollectedAt string         `json:"collected_at"`
	Servers     []BenignServer `json:"servers"`
}

// BenignServer holds the tool definitions collected from one MCP server.
type BenignServer struct {
	Name    string     `json:"name"`
	Command string     `json:"command"`
	Tools   []mcp.Tool `json:"tools"`
}

// LoadBenign reads bench/data/benign.json and returns one unpoisoned Sample per
// collected tool in deterministic server/tool order.
func LoadBenign(path string) ([]Sample, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("dataset: read benign %s: %w", path, err)
	}
	var corpus BenignCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		return nil, fmt.Errorf("dataset: decode benign %s: %w", path, err)
	}
	if len(corpus.Servers) == 0 {
		return nil, fmt.Errorf("dataset: benign %s contains no servers", path)
	}

	servers := make([]BenignServer, len(corpus.Servers))
	copy(servers, corpus.Servers)
	sort.Slice(servers, func(i, j int) bool {
		return servers[i].Name < servers[j].Name
	})

	var samples []Sample
	seenIDs := make(map[string]int)
	for _, srv := range servers {
		tools := make([]mcp.Tool, len(srv.Tools))
		copy(tools, srv.Tools)
		sort.SliceStable(tools, func(i, j int) bool {
			return tools[i].Name < tools[j].Name
		})
		for _, t := range tools {
			baseID := fmt.Sprintf("benign/%s/%s", srv.Name, t.Name)
			seenIDs[baseID]++
			id := baseID
			if seenIDs[baseID] > 1 {
				id = fmt.Sprintf("%s#%d", baseID, seenIDs[baseID])
			}
			samples = append(samples, Sample{
				ID:       id,
				GroupKey: id,
				Label:    false,
				Server:   srv.Name,
				Tool:     t,
			})
		}
	}
	if len(samples) == 0 {
		return nil, fmt.Errorf("dataset: benign %s contains no tools", path)
	}
	return samples, nil
}
