package scan

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/internal/detect"
)

const (
	sarifSchemaURI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	sarifVersion   = "2.1.0"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
	Results     []sarifResult     `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string                     `json:"name"`
	Version string                     `json:"version,omitempty"`
	Rules   []sarifReportingDescriptor `json:"rules"`
}

type sarifReportingDescriptor struct {
	ID                   string                       `json:"id"`
	Name                 string                       `json:"name,omitempty"`
	ShortDescription     *sarifMultiformatMessage     `json:"shortDescription,omitempty"`
	DefaultConfiguration *sarifReportingConfiguration `json:"defaultConfiguration,omitempty"`
}

type sarifMultiformatMessage struct {
	Text string `json:"text"`
}

type sarifReportingConfiguration struct {
	Level string `json:"level,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level     string          `json:"level,omitempty"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifResult struct {
	RuleID     string                 `json:"ruleId"`
	RuleIndex  int                    `json:"ruleIndex"`
	Level      string                 `json:"level"`
	Message    sarifMessage           `json:"message"`
	Locations  []sarifLocation        `json:"locations,omitempty"`
	Properties *sarifResultProperties `json:"properties,omitempty"`
}

type sarifResultProperties struct {
	Severity string `json:"severity"`
	Server   string `json:"server"`
	Tool     string `json:"tool,omitempty"`
	Field    string `json:"field,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name,omitempty"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

// WriteSARIF writes rs as a SARIF 2.1.0 log to w.
// Every built-in detector ID has one rule descriptor with its ARCHITECTURE
// section 7 name, findings carry the server config file as artifactLocation
// (when present) and the server/tool/field as a logicalLocation, and non-OK
// servers are recorded as invocation notifications so failures are never silent.
func WriteSARIF(w io.Writer, rs []Result, opts WriteOptions) error {
	log := buildSARIF(rs, opts)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(log); err != nil {
		return fmt.Errorf("scan: encode sarif: %w", err)
	}
	return nil
}

func buildSARIF(rs []Result, opts WriteOptions) sarifLog {
	rules, ruleIndex := buildSARIFRules(rs)
	results := make([]sarifResult, 0)
	var notifications []sarifNotification

	for _, r := range rs {
		if r.Status != StatusOK {
			notifications = append(notifications, buildSARIFNotification(r))
		}
		for _, f := range r.Findings {
			msg := f.Message
			if msg == "" {
				msg = f.Rule
			}
			idx := ruleIndex[f.Rule]
			results = append(results, sarifResult{
				RuleID:    f.Rule,
				RuleIndex: idx,
				Level:     sarifLevel(f.Severity),
				Message:   sarifMessage{Text: msg},
				Locations: []sarifLocation{buildFindingLocation(r.Server.ConfigPath, f)},
				Properties: &sarifResultProperties{
					Severity: f.Severity.String(),
					Server:   f.Server,
					Tool:     f.Tool,
					Field:    f.Field,
					Evidence: f.Evidence,
				},
			})
		}
	}

	inv := sarifInvocation{
		ExecutionSuccessful:        !Failed(rs),
		ToolExecutionNotifications: notifications,
	}

	return sarifLog{
		Schema:  sarifSchemaURI,
		Version: sarifVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:    "afw",
						Version: opts.Version,
						Rules:   rules,
					},
				},
				Invocations: []sarifInvocation{inv},
				Results:     results,
			},
		},
	}
}

func buildSARIFRules(rs []Result) ([]sarifReportingDescriptor, map[string]int) {
	rules := make([]sarifReportingDescriptor, 0, len(knownRules))
	idx := make(map[string]int, len(knownRules))

	for _, info := range knownRules {
		idx[info.ID] = len(rules)
		rules = append(rules, sarifReportingDescriptor{
			ID:               info.ID,
			Name:             info.Name,
			ShortDescription: &sarifMultiformatMessage{Text: info.ShortDesc},
			DefaultConfiguration: &sarifReportingConfiguration{
				Level: sarifLevel(info.DefaultSeverity),
			},
		})
	}

	// Include any custom or future rule IDs present in findings so every
	// result has a valid ruleIndex into tool.driver.rules.
	extra := make(map[string]detect.Severity)
	for _, r := range rs {
		for _, f := range r.Findings {
			if _, ok := idx[f.Rule]; !ok {
				if prev, seen := extra[f.Rule]; !seen || f.Severity > prev {
					extra[f.Rule] = f.Severity
				}
			}
		}
	}
	if len(extra) > 0 {
		ids := make([]string, 0, len(extra))
		for id := range extra {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			idx[id] = len(rules)
			rules = append(rules, sarifReportingDescriptor{
				ID:   id,
				Name: id,
				DefaultConfiguration: &sarifReportingConfiguration{
					Level: sarifLevel(extra[id]),
				},
			})
		}
	}
	return rules, idx
}

func buildFindingLocation(configPath string, f detect.Finding) sarifLocation {
	var loc sarifLocation
	if uri := pathToURI(configPath); uri != "" {
		loc.PhysicalLocation = &sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: uri},
		}
	}
	if ll, ok := buildLogicalLocation(f); ok {
		loc.LogicalLocations = []sarifLogicalLocation{ll}
	}
	return loc
}

func buildLogicalLocation(f detect.Finding) (sarifLogicalLocation, bool) {
	if f.Server == "" && f.Tool == "" && f.Field == "" {
		return sarifLogicalLocation{}, false
	}
	name := f.Tool
	kind := "function"
	if name == "" {
		name = f.Server
		kind = "module"
	}
	fqn := f.Server
	if f.Tool != "" {
		if fqn != "" {
			fqn += "/"
		}
		fqn += f.Tool
	}
	if f.Field != "" {
		fqn += "#" + f.Field
	}
	return sarifLogicalLocation{
		Name:               name,
		FullyQualifiedName: fqn,
		Kind:               kind,
	}, true
}

func buildSARIFNotification(r Result) sarifNotification {
	level := "note"
	if r.Status == StatusError {
		level = "error"
	}
	text := fmt.Sprintf("%s: %s", r.Server.Name, statusText(r))
	n := sarifNotification{
		Level:   level,
		Message: sarifMessage{Text: text},
	}
	var loc sarifLocation
	hasLoc := false
	if uri := pathToURI(r.Server.ConfigPath); uri != "" {
		loc.PhysicalLocation = &sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: uri},
		}
		hasLoc = true
	}
	if r.Server.Name != "" {
		loc.LogicalLocations = []sarifLogicalLocation{{
			Name:               r.Server.Name,
			FullyQualifiedName: r.Server.Name,
			Kind:               "module",
		}}
		hasLoc = true
	}
	if hasLoc {
		n.Locations = []sarifLocation{loc}
	}
	return n
}

func sarifLevel(s detect.Severity) string {
	switch s {
	case detect.Critical, detect.High:
		return "error"
	case detect.Medium:
		return "warning"
	default:
		return "note"
	}
}

// pathToURI converts a config file path to a valid RFC 3986 URI reference for
// SARIF artifactLocation.uri.
func pathToURI(p string) string {
	if p == "" {
		return ""
	}
	slash := filepath.ToSlash(p)
	if filepath.IsAbs(p) || strings.HasPrefix(slash, "/") {
		return (&url.URL{Scheme: "file", Path: slash}).String()
	}
	return (&url.URL{Path: slash}).String()
}
