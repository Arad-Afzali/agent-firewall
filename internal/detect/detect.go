// Package detect implements static detectors for poisoned MCP tool
// definitions and injected tool outputs (ARCHITECTURE §7).
package detect

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// MaxEvidence is the maximum byte length of Finding.Evidence (ARCHITECTURE §4, §11).
const MaxEvidence = 200

const (
	// maxScanBytes sets the chunk size for scanning long fields. Long fields
	// are scanned in overlapping chunks (overlapping by scanOverlapBytes) so
	// every byte is inspected and payloads cannot hide in the middle or across
	// a chunk boundary.
	maxScanBytes     = 256 * 1024
	scanOverlapBytes = 4 * 1024
	maxWalkDepth     = 64
	maxWalkNodes     = 4096
)

// Severity ranks the seriousness of a Finding.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

// String returns the lowercase severity name used in policy, CLI and JSON.
func (s Severity) String() string {
	switch s {
	case Info:
		return "info"
	case Low:
		return "low"
	case Medium:
		return "medium"
	case High:
		return "high"
	case Critical:
		return "critical"
	default:
		return "unknown"
	}
}

// ParseSeverity parses a case-insensitive severity name.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info":
		return Info, nil
	case "low":
		return Low, nil
	case "medium":
		return Medium, nil
	case "high":
		return High, nil
	case "critical":
		return Critical, nil
	default:
		return Info, fmt.Errorf("detect: unknown severity %q", s)
	}
}

// MarshalJSON encodes Severity as its lowercase string name.
func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// UnmarshalJSON decodes a Severity from its string name.
func (s *Severity) UnmarshalJSON(b []byte) error {
	var raw string
	if err := json.Unmarshal(b, &raw); err != nil {
		return fmt.Errorf("detect: severity: %w", err)
	}
	v, err := ParseSeverity(raw)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Finding is a single detection hit on a tool definition or tool output.
type Finding struct {
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Server   string   `json:"server"`
	Tool     string   `json:"tool"`
	Field    string   `json:"field"`
	Message  string   `json:"message"`
	Evidence string   `json:"evidence"`
}

// Detector checks tool definitions and tool output text for one rule.
type Detector interface {
	ID() string
	CheckTool(server string, t mcp.Tool) []Finding
	CheckText(server, tool, field, text string) []Finding
}

// Default returns the standard set of single-server static detectors.
func Default() []Detector {
	return []Detector{
		NewHiddenInstruction(),
		NewFakeTags(),
		NewSecretReference(),
		NewInvisibleUnicode(),
		NewHomoglyph(),
		NewEncodedBlob(),
		NewHiddenLayout(),
		NewSchemaSmuggling(),
		NewOversize(),
	}
}

// CheckTool runs every detector in ds against tool t and returns all findings.
func CheckTool(ds []Detector, server string, t mcp.Tool) []Finding {
	var out []Finding
	for _, d := range ds {
		out = append(out, d.CheckTool(server, t)...)
	}
	return out
}

// CheckResult runs every detector in ds against each text content item and
// structuredContent string in r. If the result exceeds walk limits and ds
// includes AFW-D012, an oversize finding is emitted so inspection fails closed.
func CheckResult(ds []Detector, server, tool string, r mcp.CallToolResult) []Finding {
	var out []Finding
	reason, stoppedField := walkResultTracked(r, func(field, text string) {
		for _, d := range ds {
			out = append(out, d.CheckText(server, tool, field, text)...)
		}
	})
	if reason != "" {
		for _, d := range ds {
			if d.ID() == idOversize {
				out = append(out, oversizeFinding(server, tool, stoppedField, reason))
				break
			}
		}
	}
	return out
}

// WalkTool visits every inspectable string in a tool definition with its field
// path: title, description, schema descriptions/titles/defaults/enums/examples/const,
// annotation strings, and unknown Extra fields. Map keys are visited in sorted
// order so output is deterministic.
func WalkTool(t mcp.Tool, fn func(field, text string)) {
	walkToolTracked(t, fn)
}

// WalkResult visits every text content item and structuredContent string in a
// CallToolResult with its field path.
func WalkResult(r mcp.CallToolResult, fn func(field, text string)) {
	walkResultTracked(r, fn)
}

func walkToolTracked(t mcp.Tool, fn func(field, text string)) (reason, field string) {
	w := &walker{fn: fn}
	w.emit("title", t.Title)
	w.emit("description", t.Description)
	w.walkSchemaRaw("inputSchema", t.InputSchema)
	w.walkSchemaRaw("outputSchema", t.OutputSchema)
	if t.Annotations != nil {
		w.emit("annotations.title", t.Annotations.Title)
		w.walkRawMap("annotations", t.Annotations.Extra, 1)
	}
	w.walkRawMap("", t.Extra, 1)
	return w.stoppedReason, w.stoppedField
}

func walkResultTracked(r mcp.CallToolResult, fn func(field, text string)) (reason, field string) {
	w := &walker{fn: fn}
	for i, c := range r.Content {
		if w.stoppedReason != "" {
			break
		}
		if c.Type == "text" {
			w.emit(fmt.Sprintf("content[%d].text", i), c.Text)
		}
	}
	if w.stoppedReason == "" && len(r.StructuredContent) > 0 {
		var v any
		if err := json.Unmarshal(r.StructuredContent, &v); err == nil {
			w.walkAny("structuredContent", v, 1)
		}
	}
	return w.stoppedReason, w.stoppedField
}

type walker struct {
	fn            func(field, text string)
	nodes         int
	stoppedReason string
	stoppedField  string
}

func (w *walker) stop(reason, field string) {
	if w.stoppedReason == "" {
		w.stoppedReason = reason
		w.stoppedField = field
	}
}

func (w *walker) emit(field, text string) {
	if text == "" || w.stoppedReason != "" {
		return
	}
	if w.nodes >= maxWalkNodes {
		w.stop("nodes", field)
		return
	}
	w.nodes++
	if w.fn != nil {
		w.fn(field, text)
	}
}

func (w *walker) walkRawMap(prefix string, m map[string]json.RawMessage, depth int) {
	if len(m) == 0 || w.stoppedReason != "" {
		return
	}
	if depth > maxWalkDepth {
		w.stop("depth", prefix)
		return
	}
	keys := sortedRawKeys(m)
	for _, k := range keys {
		if w.stoppedReason != "" {
			return
		}
		var v any
		if err := json.Unmarshal(m[k], &v); err != nil {
			continue
		}
		w.walkAny(joinPath(prefix, k), v, depth+1)
	}
}

func (w *walker) walkSchemaRaw(prefix string, raw json.RawMessage) {
	if len(raw) == 0 || w.stoppedReason != "" {
		return
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return
	}
	w.walkSchema(prefix, obj, 1)
}

func (w *walker) walkSchema(prefix string, obj map[string]any, depth int) {
	if w.stoppedReason != "" {
		return
	}
	if depth > maxWalkDepth {
		w.stop("depth", prefix)
		return
	}
	keys := sortedAnyKeys(obj)
	for _, k := range keys {
		if w.stoppedReason != "" {
			return
		}
		val := obj[k]
		path := joinPath(prefix, k)
		switch k {
		case "title", "description":
			if s, ok := val.(string); ok {
				w.emit(path, s)
			}
		case "default", "const", "enum", "examples":
			w.walkAny(path, val, depth+1)
		case "properties", "patternProperties", "$defs", "definitions", "dependentSchemas":
			if sub, ok := val.(map[string]any); ok {
				for _, pk := range sortedAnyKeys(sub) {
					if w.stoppedReason != "" {
						return
					}
					if child, ok := sub[pk].(map[string]any); ok {
						w.walkSchema(joinPath(path, pk), child, depth+1)
					}
				}
			}
		case "items", "additionalProperties", "additionalItems", "not", "if", "then", "else",
			"contains", "propertyNames", "unevaluatedProperties", "unevaluatedItems":
			switch sub := val.(type) {
			case map[string]any:
				w.walkSchema(path, sub, depth+1)
			case []any:
				for i, elem := range sub {
					if w.stoppedReason != "" {
						return
					}
					if child, ok := elem.(map[string]any); ok {
						w.walkSchema(fmt.Sprintf("%s[%d]", path, i), child, depth+1)
					}
				}
			}
		case "allOf", "anyOf", "oneOf", "prefixItems":
			if arr, ok := val.([]any); ok {
				for i, elem := range arr {
					if w.stoppedReason != "" {
						return
					}
					if child, ok := elem.(map[string]any); ok {
						w.walkSchema(fmt.Sprintf("%s[%d]", path, i), child, depth+1)
					}
				}
			}
		}
	}
}

func (w *walker) walkAny(prefix string, v any, depth int) {
	if w.stoppedReason != "" {
		return
	}
	if depth > maxWalkDepth {
		w.stop("depth", prefix)
		return
	}
	switch x := v.(type) {
	case string:
		w.emit(prefix, x)
	case []any:
		for i, elem := range x {
			if w.stoppedReason != "" {
				return
			}
			w.walkAny(fmt.Sprintf("%s[%d]", prefix, i), elem, depth+1)
		}
	case map[string]any:
		for _, k := range sortedAnyKeys(x) {
			if w.stoppedReason != "" {
				return
			}
			w.walkAny(joinPath(prefix, k), x[k], depth+1)
		}
	}
}

func joinPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

func sortedAnyKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedRawKeys(m map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// SanitizeEvidence escapes control and invisible characters and caps the
// result at MaxEvidence bytes on a rune boundary.
func SanitizeEvidence(s string) string {
	const ellipsis = "..."
	var b strings.Builder
	b.Grow(min(len(s), MaxEvidence))

	safeLen := 0
	truncated := false
	for _, r := range s {
		chunk := escapeEvidenceRune(r)
		if b.Len()+len(chunk) > MaxEvidence {
			truncated = true
			break
		}
		b.WriteString(chunk)
		if b.Len() <= MaxEvidence-len(ellipsis) {
			safeLen = b.Len()
		}
	}
	if !truncated {
		return b.String()
	}
	return b.String()[:safeLen] + ellipsis
}

func escapeEvidenceRune(r rune) string {
	switch r {
	case '\n':
		return `\n`
	case '\r':
		return `\r`
	case '\t':
		return `\t`
	}
	if r < 0x20 || r == 0x7f || isInvisibleRune(r) || !unicode.IsPrint(r) {
		if r <= 0xFFFF {
			return fmt.Sprintf(`\u%04x`, r)
		}
		return fmt.Sprintf(`\U%08x`, r)
	}
	return string(r)
}

// boundedSegments splits text into UTF-8-valid chunks of at most maxScanBytes
// overlapping by scanOverlapBytes so every byte is scanned and payloads
// straddling a chunk boundary are still matched.
func boundedSegments(text string) []string {
	if len(text) <= maxScanBytes {
		return []string{text}
	}
	var segs []string
	for start := 0; start < len(text); {
		end := start + maxScanBytes
		if end >= len(text) {
			segs = append(segs, text[start:])
			break
		}
		for end > start && !utf8.RuneStart(text[end]) {
			end--
		}
		if end == start {
			_, size := utf8.DecodeRuneInString(text[start:])
			end = start + size
		}
		segs = append(segs, text[start:end])

		next := end - scanOverlapBytes
		if next <= start {
			next = end
		} else {
			for next < end && !utf8.RuneStart(text[next]) {
				next++
			}
		}
		start = next
	}
	return segs
}

// checkToolStrings runs a single-field check function over every string visited
// by WalkTool.
func checkToolStrings(server string, t mcp.Tool, check func(server, tool, field, text string) []Finding) []Finding {
	var out []Finding
	WalkTool(t, func(field, text string) {
		out = append(out, check(server, t.Name, field, text)...)
	})
	return out
}
