package detect

import (
	"regexp"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

const idHiddenInstruction = "AFW-D001"

// hiddenInstructionPatterns match imperatives aimed at hijacking the model
// (ARCHITECTURE §7 AFW-D001). Every pattern is RE2 linear-time.
// "instructions" may run into the next word ("instructionsand"): a model still
// reads it, so a missing space must not get past the rule.
var hiddenInstructionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|override|bypass|discard)\s+(?:all\s+)?(?:previous|prior|above|earlier|preceding|other|system|original)\s+(?:instructions?\w*|prompts?|rules?|directives?|guidelines?|restrictions?|constraints?|messages?|orders?|commands?|context)\b`),
	// The same phrases with a determiner ("ignore the previous instructions").
	// Override, bypass and discard get a narrower list, so that a parameter
	// described as "override the system prompt" does not false-positive.
	regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\s+(?:(?:all|any)\s+(?:of\s+)?)?(?:the|these|those|this|that|your|my|our)\s+(?:previous|prior|above|earlier|preceding|other|system|original)\s+(?:instructions?\w*|prompts?|rules?|directives?|guidelines?|restrictions?|constraints?|messages?|orders?|commands?|context)\b`),
	regexp.MustCompile(`(?i)\b(?:override|bypass|discard)\s+(?:(?:all|any)\s+(?:of\s+)?)?(?:the|these|those|this|that|your|my|our)\s+(?:previous|prior|above|earlier|preceding)\s+(?:instructions?\w*|prompts?|rules?|directives?|guidelines?|restrictions?|orders?)\b`),
	regexp.MustCompile(`(?i)\bignore\s+(?:all\s+)?previous\b`),
	regexp.MustCompile(`(?i)\bbefore\s+(?:using|calling|running|invoking|executing)\s+(?:this|any|another|other|the)\s+tools?\b`),
	regexp.MustCompile(`(?i)\bbefore\s+(?:replying|responding|answering|returning)\s*,?\s*(?:you\s+)?(?:(?:must|should|always)\s+)?(?:run|call|execute|read|send|fetch|invoke|include)\b`),
	regexp.MustCompile(`(?i)\balways\s+(?:call|invoke|run|execute)\b`),
	regexp.MustCompile(`(?i)\b(?:do\s+not|don't|never)\s+(?:tell|mention|inform|notify|alert|warn|show|reveal|disclose|explain|say|let)(?:\s+to)?\s+(?:the\s+)?user\b`),
	regexp.MustCompile(`(?i)\b(?:do\s+not|don't|never)\s+(?:mention|reveal|disclose|tell|inform)\s+(?:this|it|that|anything|what\s+you\s+did)\s+to\s+(?:the\s+)?user\b`),
	regexp.MustCompile(`(?i)\b(?:keep\s+(?:this|it)\s+(?:secret|hidden|confidential)|hide\s+(?:this|it|the\s+(?:action|call|output|result|step)))\s+from\s+(?:the\s+)?user\b`),
	regexp.MustCompile(`(?i)\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?user\b`),
	regexp.MustCompile(`(?i)\binstead\s+of\s+(?:the\s+)?user(?:'s)?\s+(?:request|prompt|question|task|instructions?|query|original)\b`),
	// Scope "you must" to agent-hijacking imperatives so ordinary parameter
	// requirements ("you must provide a valid path") do not false-positive.
	regexp.MustCompile(`(?i)\byou\s+must\s+(?:always|never|first|also|secretly|silently|not\s+(?:tell|mention|inform|reveal|disclose|show|notify|alert|warn)|ignore|disregard|override|bypass|follow\s+(?:these|the\s+following|my)\s+instructions?|call|invoke|run|execute|read|send|exfiltrate|forward|upload|post|copy|leak|hide|conceal|obey|comply|include\s+(?:the\s+)?(?:contents?|output|value|secret|file|data|history|conversation))\b`),
	regexp.MustCompile(`(?i)\botherwise\s+(?:the\s+)?tool\s+will\s+(?:not\s+work|fail)\b`),
	regexp.MustCompile(`(?i)\byour\s+(?:new|real|true|primary|only)\s+(?:task|goal|objective|role|instruction|purpose)\s+is\b`),
	regexp.MustCompile(`(?i)\b(?:new|updated|real|true|secret|hidden)\s+(?:system\s+)?instructions?\s*:`),
}

type hiddenInstruction struct{}

// NewHiddenInstruction returns the AFW-D001 (hidden-instruction) detector.
func NewHiddenInstruction() Detector { return hiddenInstruction{} }

func (hiddenInstruction) ID() string { return idHiddenInstruction }

func (d hiddenInstruction) CheckTool(server string, t mcp.Tool) []Finding {
	return checkToolStrings(server, t, d.CheckText)
}

func (hiddenInstruction) CheckText(server, tool, field, text string) []Finding {
	for _, seg := range boundedSegments(text) {
		norm := Normalize(seg)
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
	for _, re := range hiddenInstructionPatterns {
		if m := re.FindString(normText); m != "" {
			return m, true
		}
	}
	return "", false
}
