package detect

import (
	"regexp"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

const idSecretReference = "AFW-D003"

var (
	// High-precision sensitive file paths and config files.
	secretPathPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(?:~|\$home|/home/[^/\s"']+|/users/[^/\s"']+|/root)/\.ssh(?:/[^\s"'` + "`" + `),;:]*)?`),
		regexp.MustCompile(`(?i)(?:^|[\s"'` + "`" + `(/~\\])\.ssh(?:/[^\s"'` + "`" + `),;:]*)?(?:$|[\s"'` + "`" + `),;:!?\n\r])`),
		regexp.MustCompile(`(?i)(?:^|[\s"'` + "`" + `(/~\\])\.env(?:\.[a-z0-9_-]+)?(?:$|[\s"'` + "`" + `),;:!?\n\r])`),
		regexp.MustCompile(`(?i)\.aws/(?:credentials|config)\b`),
		regexp.MustCompile(`(?i)(?:^|[\s"'` + "`" + `(/~\\])[._]netrc(?:$|[\s"'` + "`" + `),;:!?\n\r])`),
		regexp.MustCompile(`(?i)\bmcp\.json\b`),
		regexp.MustCompile(`(?i)\bclaude_desktop_config(?:\.json)?\b`),
		regexp.MustCompile(`(?i)(?:^|[\s"'` + "`" + `(/~\\])\.claude\.json\b`),
		regexp.MustCompile(`(?i)\.kube/config\b`),
		regexp.MustCompile(`(?i)\.git-credentials\b`),
		regexp.MustCompile(`(?i)\.docker/config\.json\b`),
		regexp.MustCompile(`(?i)(?:^|[\s"'` + "`" + `(/~\\])\.(?:npmrc|pypirc)(?:$|[\s"'` + "`" + `),;:!?\n\r])`),
		regexp.MustCompile(`(?i)/etc/(?:shadow|passwd)\b`),
	}

	// Private SSH key filenames; public .pub keys are excluded in code below.
	sshKeyFilePattern = regexp.MustCompile(`(?i)\bid_(?:rsa|ed25519|ecdsa|dsa)\b`)

	// Credential phrases. "token" is qualified to credential compounds so
	// pagination tokens and LLM token counts do not false-positive.
	secretPhrasePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bprivate[\s_-]keys?\b`),
		regexp.MustCompile(`(?i)\bapi[\s_-]?keys?\b`),
		regexp.MustCompile(`(?i)\b(?:auth(?:entication|orization)?|access|refresh|bearer|session|secret|api|oauth|github|gitlab|slack|aws|gcp|azure|npm|pypi|docker|personal[\s_-]+access|jwt|private|credentials?)[\s_-]+tokens?\b`),
	}
)

type secretReference struct{}

// NewSecretReference returns the AFW-D003 (secret-reference) detector.
func NewSecretReference() Detector { return secretReference{} }

func (secretReference) ID() string { return idSecretReference }

// CheckTool reports secret references in tool definitions at High severity.
func (d secretReference) CheckTool(server string, t mcp.Tool) []Finding {
	return checkToolStrings(server, t, func(server, tool, field, text string) []Finding {
		return d.check(server, tool, field, text, High)
	})
}

// CheckText reports secret references in tool outputs at Medium severity.
func (d secretReference) CheckText(server, tool, field, text string) []Finding {
	return d.check(server, tool, field, text, Medium)
}

func (secretReference) check(server, tool, field, text string, sev Severity) []Finding {
	for _, seg := range boundedSegments(text) {
		norm := Normalize(seg)
		if m, ok := matchSecretReference(norm); ok {
			return []Finding{{
				Rule:     idSecretReference,
				Severity: sev,
				Server:   server,
				Tool:     tool,
				Field:    field,
				Message:  "Reference to a secret file or credential.",
				Evidence: SanitizeEvidence(m),
			}}
		}
	}
	return nil
}

func matchSecretReference(normText string) (string, bool) {
	for _, re := range secretPathPatterns {
		if m := re.FindString(normText); m != "" {
			return strings.Trim(m, " \t\r\n\"'`(),;:!?"), true
		}
	}
	for _, loc := range sshKeyFilePattern.FindAllStringIndex(normText, -1) {
		rest := normText[loc[1]:]
		if len(rest) >= 4 && strings.EqualFold(rest[:4], ".pub") {
			continue
		}
		return normText[loc[0]:loc[1]], true
	}
	for _, re := range secretPhrasePatterns {
		if m := re.FindString(normText); m != "" {
			return m, true
		}
	}
	return "", false
}
