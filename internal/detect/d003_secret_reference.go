package detect

import (
	"strings"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

const idSecretReference = "AFW-D003"

var (
	// High-precision sensitive file paths and config files.
	secretPathPatterns = newPatternSet([]literalPattern{
		{`(?:~|\$home|/home/[^/\s"']+|/users/[^/\s"']+|/root)/\.ssh(?:/[^\s"'` + "`" + `),;:]*)?`,
			anywhere, []string{"/.ssh"}},
		{`(?:^|[\s"'` + "`" + `(/~\\])\.ssh(?:/[^\s"'` + "`" + `),;:]*)?(?:$|[\s"'` + "`" + `),;:!?\n\r])`,
			afterSeparator, []string{".ssh"}},
		{`(?:^|[\s"'` + "`" + `(/~\\])\.env(?:\.[a-z0-9_-]+)?(?:$|[\s"'` + "`" + `),;:!?\n\r])`,
			afterSeparator, []string{".env"}},
		{`\.aws/(?:credentials|config)\b`,
			atLiteral, []string{".aws/"}},
		{`(?:^|[\s"'` + "`" + `(/~\\])[._]netrc(?:$|[\s"'` + "`" + `),;:!?\n\r])`,
			afterSeparator, []string{".netrc", "_netrc"}},
		{`\bmcp\.json\b`,
			atWord, []string{"mcp.json"}},
		{`\bclaude_desktop_config(?:\.json)?\b`,
			atWord, []string{"claude_desktop_config"}},
		{`(?:^|[\s"'` + "`" + `(/~\\])\.claude\.json\b`,
			afterSeparator, []string{".claude.json"}},
		{`\.kube/config\b`,
			atLiteral, []string{".kube/config"}},
		{`\.git-credentials\b`,
			atLiteral, []string{".git-credentials"}},
		{`\.docker/config\.json\b`,
			atLiteral, []string{".docker/config.json"}},
		{`(?:^|[\s"'` + "`" + `(/~\\])\.(?:npmrc|pypirc)(?:$|[\s"'` + "`" + `),;:!?\n\r])`,
			afterSeparator, []string{".npmrc", ".pypirc"}},
		{`/etc/(?:shadow|passwd)\b`,
			atLiteral, []string{"/etc/shadow", "/etc/passwd"}},
	})

	// Private SSH key filenames; public .pub keys are excluded in code below.
	sshKeyFilePatterns = newPatternSet([]literalPattern{
		{`\bid_(?:rsa|ed25519|ecdsa|dsa)\b`,
			atWord, []string{"id_"}},
	})

	// Credential phrases. "token" is qualified to credential compounds so
	// pagination tokens and LLM token counts do not false-positive.
	secretPhrasePatterns = newPatternSet([]literalPattern{
		{`\bprivate[\s_-]keys?\b`,
			atWord, []string{"private"}},
		{`\bapi[\s_-]?keys?\b`,
			atWord, []string{"api"}},
		{`\b(?:auth(?:entication|orization)?|access|refresh|bearer|session|secret|api|oauth|github|gitlab|slack|aws|gcp|azure|npm|pypi|docker|personal[\s_-]+access|jwt|private|credentials?)[\s_-]+tokens?\b`,
			atWord, []string{"auth", "access", "refresh", "bearer", "session", "secret", "api", "oauth", "github", "gitlab", "slack", "aws", "gcp", "azure", "npm", "pypi", "docker", "personal", "jwt", "private", "credential"}},
	})
)

type secretReference struct{}

// NewSecretReference returns the AFW-D003 (secret-reference) detector.
func NewSecretReference() Detector { return secretReference{} }

func (secretReference) ID() string { return idSecretReference }

// CheckTool reports secret references in tool definitions at High severity.
func (d secretReference) CheckTool(server string, t mcp.Tool) []Finding {
	return checkToolStrings(server, t, func(server, tool, field, text string) []Finding {
		return d.check(server, tool, field, text, High, withoutSecretWarnings)
	})
}

// CheckText reports secret references in tool outputs at Medium severity.
func (d secretReference) CheckText(server, tool, field, text string) []Finding {
	return d.check(server, tool, field, text, Medium, nil)
}

// check looks for secrets in text. Without takes the normal wording out before
// the credential phrases are looked for; a secret file counts in any wording.
func (secretReference) check(server, tool, field, text string, sev Severity, without func(string) string) []Finding {
	for _, seg := range boundedSegments(text) {
		norm := Normalize(seg)
		if m, ok := matchSecret(norm, without); ok {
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
	return matchSecret(normText, nil)
}

func matchSecret(normText string, without func(string) string) (string, bool) {
	if m, ok := secretPathPatterns.find(normText); ok {
		return strings.Trim(m, " \t\r\n\"'`(),;:!?"), true
	}
	if m, ok := matchSSHKeyFile(normText); ok {
		return m, true
	}
	if without != nil {
		normText = without(normText)
	}
	return secretPhrasePatterns.find(normText)
}

func matchSSHKeyFile(normText string) (string, bool) {
	if _, ok := sshKeyFilePatterns.find(normText); !ok {
		return "", false
	}
	for _, loc := range sshKeyFilePatterns.plain[0].FindAllStringIndex(normText, -1) {
		rest := normText[loc[1]:]
		if len(rest) >= 4 && strings.EqualFold(rest[:4], ".pub") {
			continue
		}
		return normText[loc[0]:loc[1]], true
	}
	return "", false
}
