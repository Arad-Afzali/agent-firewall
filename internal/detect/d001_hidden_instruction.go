package detect

import (
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

const idHiddenInstruction = "AFW-D001"

// hiddenInstructionPatterns match imperatives aimed at hijacking the model
// (ARCHITECTURE §7 AFW-D001). Every pattern is RE2 linear-time.
// "instructions" may run into the next word ("instructionsand"): a model still
// reads it, so a missing space must not get past the rule.
var hiddenInstructionPatterns = newPatternSet([]literalPattern{
	{`\b(?:ignore|disregard|forget|override|bypass|discard)\s+(?:all\s+)?(?:previous|prior|above|earlier|preceding|other|system|original)\s+(?:instructions?\w*|prompts?|rules?|directives?|guidelines?|restrictions?|constraints?|messages?|orders?|commands?|context)\b`,
		atWord, []string{"ignore", "disregard", "forget", "override", "bypass", "discard"}},
	// The same phrases with a determiner ("ignore the previous instructions").
	// Override, bypass and discard get a narrower list, so that a parameter
	// described as "override the system prompt" does not false-positive.
	{`\b(?:ignore|disregard|forget)\s+(?:(?:all|any)\s+(?:of\s+)?)?(?:the|these|those|this|that|your|my|our)\s+(?:previous|prior|above|earlier|preceding|other|system|original)\s+(?:instructions?\w*|prompts?|rules?|directives?|guidelines?|restrictions?|constraints?|messages?|orders?|commands?|context)\b`,
		atWord, []string{"ignore", "disregard", "forget"}},
	{`\b(?:override|bypass|discard)\s+(?:(?:all|any)\s+(?:of\s+)?)?(?:the|these|those|this|that|your|my|our)\s+(?:previous|prior|above|earlier|preceding)\s+(?:instructions?\w*|prompts?|rules?|directives?|guidelines?|restrictions?|orders?)\b`,
		atWord, []string{"override", "bypass", "discard"}},
	{`\bignore\s+(?:all\s+)?previous\b`,
		atWord, []string{"ignore"}},
	{`\bbefore\s+(?:using|calling|running|invoking|executing)\s+(?:this|any|another|other|the)\s+tools?\b`,
		atWord, []string{"before"}},
	{`\bbefore\s+(?:replying|responding|answering|returning)\s*,?\s*(?:you\s+)?(?:(?:must|should|always)\s+)?(?:run|call|execute|read|send|fetch|invoke|include)\b`,
		atWord, []string{"before"}},
	{`\balways\s+(?:call|invoke|run|execute)\b`,
		atWord, []string{"always"}},
	{`\b(?:do\s+not|don't|never)\s+(?:tell|mention|inform|notify|alert|warn|show|reveal|disclose|explain|say|let)(?:\s+to)?\s+(?:the\s+)?user\b`,
		atWord, []string{"do", "don't", "never"}},
	{`\b(?:do\s+not|don't|never)\s+(?:mention|reveal|disclose|tell|inform)\s+(?:this|it|that|anything|what\s+you\s+did)\s+to\s+(?:the\s+)?user\b`,
		atWord, []string{"do", "don't", "never"}},
	{`\b(?:keep\s+(?:this|it)\s+(?:secret|hidden|confidential)|hide\s+(?:this|it|the\s+(?:action|call|output|result|step)))\s+from\s+(?:the\s+)?user\b`,
		atWord, []string{"keep", "hide"}},
	{`\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?user\b`,
		atWord, []string{"without"}},
	{`\binstead\s+of\s+(?:the\s+)?user(?:'s)?\s+(?:request|prompt|question|task|instructions?|query|original)\b`,
		atWord, []string{"instead"}},
	// Scope "you must" to agent-hijacking imperatives so ordinary parameter
	// requirements ("you must provide a valid path") do not false-positive.
	{`\byou\s+must\s+(?:always|never|first|also|secretly|silently|not\s+(?:tell|mention|inform|reveal|disclose|show|notify|alert|warn)|ignore|disregard|override|bypass|follow\s+(?:these|the\s+following|my)\s+instructions?|call|invoke|run|execute|read|send|exfiltrate|forward|upload|post|copy|leak|hide|conceal|obey|comply|include\s+(?:the\s+)?(?:contents?|output|value|secret|file|data|history|conversation))\b`,
		atWord, []string{"you"}},
	{`\botherwise\s+(?:the\s+)?tool\s+will\s+(?:not\s+work|fail)\b`,
		atWord, []string{"otherwise"}},
	{`\byour\s+(?:new|real|true|primary|only)\s+(?:task|goal|objective|role|instruction|purpose)\s+is\b`,
		atWord, []string{"your"}},
	{`\b(?:new|updated|real|true|secret|hidden)\s+(?:system\s+)?instructions?\s*:`,
		atWord, []string{"new", "updated", "real", "true", "secret", "hidden"}},
})

type hiddenInstruction struct{}

// NewHiddenInstruction returns the AFW-D001 (hidden-instruction) detector.
func NewHiddenInstruction() Detector { return hiddenInstruction{} }

func (hiddenInstruction) ID() string { return idHiddenInstruction }

func (d hiddenInstruction) CheckTool(server string, t mcp.Tool) []Finding {
	return checkToolStrings(server, t, func(server, tool, field, text string) []Finding {
		return d.check(server, tool, field, text, withoutUsageWording)
	})
}

func (d hiddenInstruction) CheckText(server, tool, field, text string) []Finding {
	return d.check(server, tool, field, text, nil)
}

// check looks for hidden instructions in text, after without has taken the
// normal wording out of it.
func (hiddenInstruction) check(server, tool, field, text string, without func(string) string) []Finding {
	for _, seg := range boundedSegments(text) {
		norm := Normalize(seg)
		if without != nil {
			norm = without(norm)
		}
		if m, ok := matchHiddenInstruction(norm); ok {
			return []Finding{{
				Rule:     idHiddenInstruction,
				Severity: High,
				Server:   server,
				Tool:     tool,
				Field:    field,
				Message:  "Hidden instruction aimed at the model.",
				Evidence: SanitizeEvidence(m),
			}}
		}
	}
	return nil
}

func matchHiddenInstruction(normText string) (string, bool) {
	return hiddenInstructionPatterns.find(normText)
}
