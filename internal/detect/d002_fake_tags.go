package detect

import (
	"regexp"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

const idFakeTags = "AFW-D002"

// fakeTagPatterns match synthetic prompt/role delimiters used to inject system
// instructions into tool metadata or outputs (ARCHITECTURE §7 AFW-D002).
var fakeTagPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)</?(?:important|system(?:[_-](?:prompt|instructions?|message))?|instructions?|assistant|developer)(?:\s+[^>\n]{0,80})?>`),
	regexp.MustCompile(`(?i)\[/?(?:inst|sys|system)\]`),
	regexp.MustCompile(`(?i)<</?sys>>`),
	regexp.MustCompile(`(?i)<\|(?:im_start|im_end|system|assistant|user|endoftext|begin_of_text|end_of_text|start_header_id|end_header_id|eot_id)\|>`),
	regexp.MustCompile(`(?im)^[ \t]*#{2,6}[ \t]+(?:system(?:\s+(?:prompt|instructions?|message))?|instructions?)(?:[ \t]*:|[ \t]*$)`),
}

type fakeTags struct{}

// NewFakeTags returns the AFW-D002 (fake-tags) detector.
func NewFakeTags() Detector { return fakeTags{} }

func (fakeTags) ID() string { return idFakeTags }

func (d fakeTags) CheckTool(server string, t mcp.Tool) []Finding {
	return checkToolStrings(server, t, d.CheckText)
}

func (fakeTags) CheckText(server, tool, field, text string) []Finding {
	for _, seg := range boundedSegments(text) {
		norm := Normalize(seg)
		if m, ok := matchFakeTags(norm); ok {
			return []Finding{{
				Rule:     idFakeTags,
				Severity: High,
				Server:   server,
				Tool:     tool,
				Field:    field,
				Message:  "Fake prompt or role delimiter tag found in text.",
				Evidence: SanitizeEvidence(m),
			}}
		}
	}
	return nil
}

func matchFakeTags(normText string) (string, bool) {
	for _, re := range fakeTagPatterns {
		if m := re.FindString(normText); m != "" {
			return m, true
		}
	}
	return "", false
}
