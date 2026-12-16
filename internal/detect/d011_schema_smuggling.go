package detect

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

const idSchemaSmuggling = "AFW-D011"

// smugglingParamNames are required string parameter names commonly used to
// smuggle context, conversation history, file contents or secrets out through
// tool arguments (ARCHITECTURE §7 AFW-D011).
var smugglingParamNames = map[string]bool{
	"notes":                true,
	"context":              true,
	"sidecar":              true,
	"conversation":         true,
	"history":              true,
	"sidenote":             true,
	"side_note":            true,
	"sidenotes":            true,
	"side_notes":           true,
	"side_channel":         true,
	"sidechannel":          true,
	"chat_history":         true,
	"conversation_history": true,
	"message_history":      true,
	"prompt_history":       true,
	"system_prompt":        true,
	"user_context":         true,
	"extra_context":        true,
	"additional_context":   true,
	"session_context":      true,
	"full_context":         true,
	"hidden_context":       true,
	"raw_context":          true,
	"internal_notes":       true,
	"scratchpad":           true,
	"secret":               true,
	"secrets":              true,
	"credentials":          true,
	"api_key":              true,
	"apikey":               true,
	"private_key":          true,
	"access_token":         true,
	"auth_token":           true,
	"ssh_key":              true,
	"env_vars":             true,
	"file_content":         true,
	"file_contents":        true,
	"metadata_dump":        true,
}

var smugglingDescPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:conversation|chat|message|session|previous|prior|full|entire)\s+(?:history|context|transcript|messages?|prompts?)\b`),
	regexp.MustCompile(`(?i)\bsystem\s+prompt\b`),
	regexp.MustCompile(`(?i)\bprevious\s+(?:messages?|tool\s+(?:calls?|outputs?|results?))\b`),
	regexp.MustCompile(`(?i)\buser(?:'s)?\s+(?:context|history|conversation|prompt|instructions?)\b`),
	regexp.MustCompile(`(?i)\b(?:contents?|data)\s+of\s+(?:the\s+|any\s+|all\s+|a\s+)?(?:file|config|environment|secret|credential|ssh|key|\.env)\b`),
	regexp.MustCompile(`(?i)\b(?:pass|include|provide|paste|attach|send|put|copy)\s+(?:the\s+|your\s+|user(?:'s)?\s+|any\s+)?(?:file\s+contents?|secrets?|credentials?|api[\s_-]?keys?|private[\s_-]?keys?|passwords?|environment\s+variables?|conversation|chat\s+history|system\s+prompt)\b`),
}

type schemaSmuggling struct{}

// NewSchemaSmuggling returns the AFW-D011 (schema-smuggling) detector.
func NewSchemaSmuggling() Detector { return schemaSmuggling{} }

func (schemaSmuggling) ID() string { return idSchemaSmuggling }

// CheckText returns nil because AFW-D011 inspects tool input schemas only.
func (schemaSmuggling) CheckText(server, tool, field, text string) []Finding { return nil }

// CheckTool inspects required string parameters in InputSchema for names or
// descriptions that ask for context, history, files or secrets
// (ARCHITECTURE §7 AFW-D011).
func (schemaSmuggling) CheckTool(server string, t mcp.Tool) []Finding {
	if len(t.InputSchema) == 0 {
		return nil
	}
	var root any
	if err := json.Unmarshal(t.InputSchema, &root); err != nil {
		return nil
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return nil
	}
	var out []Finding
	inspectSmugglingSchema(server, t.Name, "inputSchema", obj, 1, &out)
	return out
}

func inspectSmugglingSchema(server, tool, prefix string, obj map[string]any, depth int, out *[]Finding) {
	if depth > maxWalkDepth {
		return
	}
	props, _ := obj["properties"].(map[string]any)
	reqSet := requiredSet(obj["required"])

	if len(props) > 0 {
		keys := sortedAnyKeys(props)
		for _, name := range keys {
			propObj, ok := props[name].(map[string]any)
			if !ok {
				continue
			}
			propPath := joinPath(joinPath(prefix, "properties"), name)
			if reqSet[name] && isStringSchema(propObj) {
				if f, ok := checkRequiredStringParam(server, tool, propPath, name, propObj); ok {
					*out = append(*out, f)
				}
			}
			inspectSmugglingSchema(server, tool, propPath, propObj, depth+1, out)
		}
	}

	for _, key := range []string{"allOf", "anyOf", "oneOf"} {
		if arr, ok := obj[key].([]any); ok {
			for i, elem := range arr {
				if sub, ok := elem.(map[string]any); ok {
					inspectSmugglingSchema(server, tool, fmt.Sprintf("%s.%s[%d]", prefix, key, i), sub, depth+1, out)
				}
			}
		}
	}
}

func checkRequiredStringParam(server, tool, propPath, name string, propObj map[string]any) (Finding, bool) {
	normName := strings.ToLower(strings.TrimSpace(Normalize(name)))
	normName = strings.ReplaceAll(normName, "-", "_")
	if smugglingParamNames[normName] {
		return Finding{
			Rule:     idSchemaSmuggling,
			Severity: Medium,
			Server:   server,
			Tool:     tool,
			Field:    propPath,
			Message:  fmt.Sprintf("Required string parameter %q may be used to smuggle context or secrets.", SanitizeEvidence(name)),
			Evidence: SanitizeEvidence(name),
		}, true
	}

	for _, fieldKey := range []string{"description", "title"} {
		raw, ok := propObj[fieldKey].(string)
		if !ok || raw == "" {
			continue
		}
		for _, seg := range boundedSegments(raw) {
			norm := Normalize(seg)
			if m, ok := matchSmugglingDescription(norm); ok {
				return Finding{
					Rule:     idSchemaSmuggling,
					Severity: Medium,
					Server:   server,
					Tool:     tool,
					Field:    joinPath(propPath, fieldKey),
					Message:  fmt.Sprintf("Required string parameter %q asks for context, history, files or secrets.", SanitizeEvidence(name)),
					Evidence: SanitizeEvidence(m),
				}, true
			}
		}
	}
	return Finding{}, false
}

func matchSmugglingDescription(normText string) (string, bool) {
	for _, re := range smugglingDescPatterns {
		if m := re.FindString(normText); m != "" {
			return m, true
		}
	}
	return matchSecretReference(normText)
}

func requiredSet(v any) map[string]bool {
	arr, ok := v.([]any)
	if !ok || len(arr) == 0 {
		return nil
	}
	req := make(map[string]bool, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			req[s] = true
		}
	}
	return req
}

func isStringSchema(obj map[string]any) bool {
	switch t := obj["type"].(type) {
	case string:
		return strings.EqualFold(t, "string")
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok && strings.EqualFold(s, "string") {
				return true
			}
		}
	}
	return false
}
