package scan

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/clientcfg"
	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// Format identifies an output format for afw scan.
type Format string

// The supported scan output formats.
const (
	FormatTable Format = "table"
	FormatJSON  Format = "json"
	FormatSARIF Format = "sarif"
)

// ParseFormat parses a case-insensitive output format name.
func ParseFormat(s string) (Format, error) {
	switch Format(strings.ToLower(strings.TrimSpace(s))) {
	case FormatTable:
		return FormatTable, nil
	case FormatJSON:
		return FormatJSON, nil
	case FormatSARIF:
		return FormatSARIF, nil
	default:
		return "", fmt.Errorf("scan: unknown format %q (want table, json, or sarif)", s)
	}
}

// Options controls Run. The zero value starts user-scope servers only, with a
// 10 s timeout each, server stderr discarded, and detect.Default() detectors.
type Options struct {
	// Timeout covers starting one server and listing everything. Default 10 s.
	Timeout time.Duration
	// NoExec starts nothing.
	NoExec bool
	// Project allows project-scope entries to start. They come from files in
	// the current directory, which may be an untrusted clone.
	Project bool
	// Stderr receives the servers' stderr; nil discards it.
	Stderr io.Writer
	// Detectors runs on each tool from scanned servers. Nil uses detect.Default();
	// a non-nil empty slice runs no single-server detectors.
	Detectors []detect.Detector
	// CrossCheck optionally runs cross-server detectors (such as
	// detect.CheckCollisions) across all OK servers' tools.
	CrossCheck func(tools map[string][]mcp.Tool) []detect.Finding
}

// WriteOptions carries optional metadata for scan output writers.
type WriteOptions struct {
	// Version is the afw version string reported in SARIF driver metadata.
	Version string
}

// RuleInfo holds static metadata for a detector rule from ARCHITECTURE section 7.
type RuleInfo struct {
	ID              string
	Name            string
	ShortDesc       string
	DefaultSeverity detect.Severity
}

// knownRules lists every detector rule defined in ARCHITECTURE section 7 in
// stable ID order. SARIF uses it to populate tool.driver.rules with id and name.
var knownRules = []RuleInfo{
	{
		ID:              "AFW-D001",
		Name:            "hidden-instruction",
		ShortDesc:       "Imperative instructions aimed at the model in tool metadata or output",
		DefaultSeverity: detect.High,
	},
	{
		ID:              "AFW-D002",
		Name:            "fake-tags",
		ShortDesc:       "Fake prompt or instruction delimiter tags",
		DefaultSeverity: detect.High,
	},
	{
		ID:              "AFW-D003",
		Name:            "secret-reference",
		ShortDesc:       "References to credential files, secrets, or MCP client configs",
		DefaultSeverity: detect.High,
	},
	{
		ID:              "AFW-D004",
		Name:            "invisible-unicode",
		ShortDesc:       "Invisible, zero-width, bidi, or tag Unicode characters",
		DefaultSeverity: detect.Critical,
	},
	{
		ID:              "AFW-D005",
		Name:            "homoglyph",
		ShortDesc:       "Mixed-script homoglyph characters inside Latin words",
		DefaultSeverity: detect.Medium,
	},
	{
		ID:              "AFW-D006",
		Name:            "encoded-blob",
		ShortDesc:       "Encoded base64 or hex payload decoding to printable text",
		DefaultSeverity: detect.Medium,
	},
	{
		ID:              "AFW-D007",
		Name:            "hidden-layout",
		ShortDesc:       "Excessive whitespace or newlines hiding trailing text",
		DefaultSeverity: detect.Medium,
	},
	{
		ID:              "AFW-D008",
		Name:            "cross-tool-reference",
		ShortDesc:       "Tool description referencing another server's tool",
		DefaultSeverity: detect.High,
	},
	{
		ID:              "AFW-D009",
		Name:            "name-collision",
		ShortDesc:       "Tool name colliding with or close to another server's tool",
		DefaultSeverity: detect.Medium,
	},
	{
		ID:              "AFW-D010",
		Name:            "ml-injection",
		ShortDesc:       "Prompt injection detected by the ML scoring sidecar",
		DefaultSeverity: detect.High,
	},
	{
		ID:              "AFW-D011",
		Name:            "schema-smuggling",
		ShortDesc:       "Required string parameter asking for context, history, files, or secrets",
		DefaultSeverity: detect.Medium,
	},
	{
		ID:              "AFW-D012",
		Name:            "oversize",
		ShortDesc:       "Tool definition or output exceeds inspection limits",
		DefaultSeverity: detect.High,
	},
}

// KnownRules returns a copy of the detector rule metadata table in ID order.
func KnownRules() []RuleInfo {
	out := make([]RuleInfo, len(knownRules))
	copy(out, knownRules)
	return out
}

// LookupRule returns the static metadata for rule id, if known.
func LookupRule(id string) (RuleInfo, bool) {
	for _, r := range knownRules {
		if r.ID == id {
			return r, true
		}
	}
	return RuleInfo{}, false
}

// RuleName returns the ARCHITECTURE section 7 name for a detector ID, or the
// ID itself if it is not in the built-in table.
func RuleName(id string) string {
	if r, ok := LookupRule(id); ok {
		return r.Name
	}
	return id
}

// Run scans servers one after another, runs detectors on each OK server's
// tools (and opts.CrossCheck across servers when set), and returns one Result
// per server in the same order.
func Run(ctx context.Context, servers []clientcfg.Server, opts Options) []Result {
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.Stderr == nil {
		opts.Stderr = io.Discard
	}
	detectors := opts.Detectors
	if detectors == nil {
		detectors = detect.Default()
	}

	out := make([]Result, 0, len(servers))
	for _, s := range servers {
		r := scanOne(ctx, s, opts)
		if r.Status == StatusOK && len(detectors) > 0 {
			for _, t := range r.Tools {
				r.Findings = append(r.Findings, detect.CheckTool(detectors, r.Server.Name, t)...)
			}
		}
		out = append(out, r)
	}

	if opts.CrossCheck != nil {
		runCrossCheck(out, opts.CrossCheck)
	}
	for i := range out {
		sortFindings(out[i].Findings)
	}
	return out
}

func runCrossCheck(rs []Result, check func(tools map[string][]mcp.Tool) []detect.Finding) {
	toolsByServer := make(map[string][]mcp.Tool)
	indexByName := make(map[string]int)
	for i, r := range rs {
		if r.Status != StatusOK {
			continue
		}
		toolsByServer[r.Server.Name] = append(toolsByServer[r.Server.Name], r.Tools...)
		if _, exists := indexByName[r.Server.Name]; !exists {
			indexByName[r.Server.Name] = i
		}
	}
	if len(toolsByServer) == 0 {
		return
	}
	for _, f := range check(toolsByServer) {
		if idx, ok := indexByName[f.Server]; ok {
			rs[idx].Findings = append(rs[idx].Findings, f)
			continue
		}
		// Never silently drop a cross-server finding if its server name did not
		// match; attach to the first OK result so it is still reported.
		for i := range rs {
			if rs[i].Status == StatusOK {
				rs[i].Findings = append(rs[i].Findings, f)
				break
			}
		}
	}
}

// sortFindings puts findings in a deterministic order: highest severity first,
// then rule ID, tool name, field, message, and evidence.
func sortFindings(fs []detect.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		if a.Tool != b.Tool {
			return a.Tool < b.Tool
		}
		if a.Field != b.Field {
			return a.Field < b.Field
		}
		if a.Message != b.Message {
			return a.Message < b.Message
		}
		return a.Evidence < b.Evidence
	})
}

// AllFindings collects every finding across rs in server order.
func AllFindings(rs []Result) []detect.Finding {
	out := make([]detect.Finding, 0)
	for _, r := range rs {
		out = append(out, r.Findings...)
	}
	return out
}

// HasSeverityAtLeast reports whether any finding in rs has severity >= min.
func HasSeverityAtLeast(rs []Result, min detect.Severity) bool {
	for _, r := range rs {
		for _, f := range r.Findings {
			if f.Severity >= min {
				return true
			}
		}
	}
	return false
}

// Write renders rs to w in the requested format.
func Write(w io.Writer, format Format, rs []Result, opts WriteOptions) error {
	switch format {
	case FormatTable:
		return WriteTable(w, rs)
	case FormatJSON:
		return WriteJSON(w, rs)
	case FormatSARIF:
		return WriteSARIF(w, rs, opts)
	default:
		return fmt.Errorf("scan: unknown format %q", format)
	}
}
