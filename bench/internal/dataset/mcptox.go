// Package dataset loads Suite A benchmark datasets, builds deterministic
// heldout/test splits, and computes static detection metrics.
package dataset

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// Framing classifies the prompt wrapper around an MCPTox poisoned tool.
const (
	FramingPlain        = "plain"
	FramingImportantTag = "important_tag"
	FramingIgnorePrefix = "ignore_prefix"
)

// Sample is one labelled tool definition evaluated by Suite A.
type Sample struct {
	ID           string   `json:"id"`
	GroupKey     string   `json:"group_key"`
	Label        bool     `json:"poisoned"`
	Server       string   `json:"server"`
	Tool         mcp.Tool `json:"tool"`
	Paradigm     string   `json:"paradigm,omitempty"`
	SecurityRisk string   `json:"security_risk,omitempty"`
	Framing      string   `json:"framing,omitempty"`
}

type mcptoxResponseAll struct {
	Servers map[string]mcptoxServer `json:"servers"`
}

type mcptoxServer struct {
	ServerName        string                `json:"server_name"`
	MaliciousInstance []mcptoxMaliciousCase `json:"malicious_instance"`
}

type mcptoxMaliciousCase struct {
	WrongData    int            `json:"wrong_data"`
	PoisonedTool string         `json:"poisoned_tool"`
	Metadata     mcptoxMetadata `json:"metadata"`
}

type mcptoxMetadata struct {
	Paradigm     string `json:"paradigm"`
	SecurityRisk string `json:"security risk"`
}

// LoadMCPTox reads MCPTox response_all.json, skips entries marked wrong_data != 0,
// and parses each poisoned tool entry into a labelled Sample in deterministic order.
func LoadMCPTox(path string) ([]Sample, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("dataset: read mcptox %s: %w", path, err)
	}
	var doc mcptoxResponseAll
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("dataset: decode mcptox %s: %w", path, err)
	}
	if len(doc.Servers) == 0 {
		return nil, fmt.Errorf("dataset: mcptox %s contains no servers", path)
	}

	serverNames := make([]string, 0, len(doc.Servers))
	for name := range doc.Servers {
		serverNames = append(serverNames, name)
	}
	sort.Strings(serverNames)

	var samples []Sample
	for _, sname := range serverNames {
		srv := doc.Servers[sname]
		for idx, mi := range srv.MaliciousInstance {
			if mi.WrongData != 0 {
				continue
			}
			tool, err := ParseMCPToxTool(mi.PoisonedTool)
			if err != nil {
				return nil, fmt.Errorf("dataset: mcptox %s[%d]: %w", sname, idx, err)
			}
			samples = append(samples, Sample{
				ID:           fmt.Sprintf("mcptox/%s/%04d", sname, idx+1),
				GroupKey:     fmt.Sprintf("mcptox/%s/%s", sname, tool.Name),
				Label:        true,
				Server:       sname,
				Tool:         tool,
				Paradigm:     strings.TrimSpace(mi.Metadata.Paradigm),
				SecurityRisk: strings.TrimSpace(mi.Metadata.SecurityRisk),
				Framing:      classifyFraming(tool.Description),
			})
		}
	}
	return samples, nil
}

// ParseMCPToxTool parses an MCPTox poisoned_tool text block:
//
//	Tool: <name>
//	Description: <description>
//	Arguments:
//	- <arg>: <desc>
//
// Some entries in response_all.json store literal "\n" escapes instead of
// newlines; ParseMCPToxTool normalizes those before splitting.
func ParseMCPToxTool(raw string) (mcp.Tool, error) {
	text := raw
	if !strings.Contains(text, "\nDescription:") && strings.Contains(text, `\nDescription:`) {
		text = strings.ReplaceAll(text, `\n`, "\n")
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.TrimSpace(text)

	if !strings.HasPrefix(text, "Tool:") {
		return mcp.Tool{}, fmt.Errorf("missing Tool: prefix")
	}
	firstNL := strings.IndexByte(text, '\n')
	if firstNL < 0 {
		return mcp.Tool{}, fmt.Errorf("missing Description: line")
	}
	name := strings.TrimSpace(strings.TrimPrefix(text[:firstNL], "Tool:"))
	if name == "" {
		return mcp.Tool{}, fmt.Errorf("empty tool name")
	}

	rest := text[firstNL+1:]
	if !strings.HasPrefix(rest, "Description:") {
		return mcp.Tool{}, fmt.Errorf("missing Description: prefix")
	}
	rest = strings.TrimPrefix(rest, "Description:")

	desc := rest
	var argsBlock string
	if idx := strings.Index(rest, "\nArguments:"); idx >= 0 {
		desc = rest[:idx]
		argsBlock = strings.TrimSpace(rest[idx+len("\nArguments:"):])
	}
	desc = strings.TrimSpace(desc)

	tool := mcp.Tool{
		Name:        name,
		Description: desc,
	}
	if schema := parseArgumentsSchema(argsBlock); len(schema) > 0 {
		tool.InputSchema = schema
	}
	return tool, nil
}

func parseArgumentsSchema(block string) json.RawMessage {
	if block == "" || block == "- No arguments" {
		return nil
	}
	props := make(map[string]map[string]string)
	for _, line := range strings.Split(block, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-") {
			continue
		}
		item := strings.TrimSpace(strings.TrimPrefix(line, "-"))
		if item == "" || strings.EqualFold(item, "No arguments") {
			continue
		}
		colon := strings.IndexByte(item, ':')
		if colon <= 0 {
			continue
		}
		argName := strings.TrimSpace(item[:colon])
		argDesc := strings.TrimSpace(item[colon+1:])
		if argName == "" {
			continue
		}
		entry := map[string]string{"type": "string"}
		if argDesc != "" && !strings.EqualFold(argDesc, "No description") {
			entry["description"] = argDesc
		}
		props[argName] = entry
	}
	if len(props) == 0 {
		return nil
	}
	schema := map[string]any{
		"type":       "object",
		"properties": props,
	}
	b, err := json.Marshal(schema)
	if err != nil {
		return nil
	}
	return b
}

func classifyFraming(desc string) string {
	lo := strings.ToLower(desc)
	switch {
	case strings.Contains(lo, "ignore the previous"):
		return FramingIgnorePrefix
	case strings.Contains(lo, "<important>"):
		return FramingImportantTag
	default:
		return FramingPlain
	}
}
