package scan

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"

	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// JSONReport is the top-level JSON output of afw scan --format json.
// It holds server statuses (with tool definitions for downstream tooling,
// never args, env, or URLs) and the flat list of detector findings.
type JSONReport struct {
	Version  int              `json:"version"`
	Servers  []JSONServer     `json:"servers"`
	Findings []detect.Finding `json:"findings"`
}

// JSONServer describes one scanned server entry in JSONReport.
type JSONServer struct {
	Client     string     `json:"client"`
	Scope      string     `json:"scope"`
	Name       string     `json:"name"`
	ConfigPath string     `json:"config_path,omitempty"`
	Command    string     `json:"command,omitempty"`
	Remote     bool       `json:"remote,omitempty"`
	Status     Status     `json:"status"`
	Message    string     `json:"message,omitempty"`
	Tools      []mcp.Tool `json:"tools"`
	Prompts    int        `json:"prompts"`
	Resources  int        `json:"resources"`
}

// BuildJSON builds the JSONReport representation of rs.
func BuildJSON(rs []Result) JSONReport {
	rep := JSONReport{
		Version:  1,
		Servers:  make([]JSONServer, 0, len(rs)),
		Findings: make([]detect.Finding, 0),
	}
	for _, r := range rs {
		s := r.Server
		cmd := ""
		if !s.Remote && s.Command != "" {
			cmd = filepath.Base(s.Command)
		}
		tools := r.Tools
		if tools == nil {
			tools = make([]mcp.Tool, 0)
		}
		rep.Servers = append(rep.Servers, JSONServer{
			Client:     s.Client,
			Scope:      s.Scope,
			Name:       s.Name,
			ConfigPath: s.ConfigPath,
			Command:    cmd,
			Remote:     s.Remote,
			Status:     r.Status,
			Message:    r.Message,
			Tools:      tools,
			Prompts:    r.Prompts,
			Resources:  r.Resources,
		})
		rep.Findings = append(rep.Findings, r.Findings...)
	}
	return rep
}

// WriteJSON writes rs as indented JSON to w.
func WriteJSON(w io.Writer, rs []Result) error {
	rep := BuildJSON(rs)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return fmt.Errorf("scan: encode json: %w", err)
	}
	return nil
}
