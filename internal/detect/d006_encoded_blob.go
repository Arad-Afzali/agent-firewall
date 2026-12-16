package detect

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

const (
	idEncodedBlob    = "AFW-D006"
	minBase64Run     = 120
	minHexRun        = 64
	maxDecodeInput   = 64 * 1024
	minPrintableText = 16
)

type encodedBlob struct{}

// NewEncodedBlob returns the AFW-D006 (encoded-blob) detector.
func NewEncodedBlob() Detector { return encodedBlob{} }

func (encodedBlob) ID() string { return idEncodedBlob }

func (d encodedBlob) CheckTool(server string, t mcp.Tool) []Finding {
	return checkToolStrings(server, t, d.CheckText)
}

// CheckText finds Base64 runs >= 120 chars or hex runs >= 64 chars that decode
// to mostly printable text, escalating from Medium to High if the decoded text
// trips D001-D003 (ARCHITECTURE §7 AFW-D006).
func (encodedBlob) CheckText(server, tool, field, text string) []Finding {
	var best *Finding
	consider := func(f Finding) {
		if best == nil || f.Severity > best.Severity {
			cp := f
			best = &cp
		}
	}

	for _, seg := range boundedSegments(text) {
		norm := Normalize(seg)

		// Check hex runs first so long hex strings (>= 120 chars) are decoded
		// as hex rather than skipped when Base64 decoding yields binary bytes.
		for _, m := range findHexRuns(norm) {
			rawHex := m
			if strings.HasPrefix(rawHex, "0x") || strings.HasPrefix(rawHex, "0X") {
				rawHex = rawHex[2:]
			}
			if decoded, ok := decodeHexText(rawHex); ok {
				consider(buildBlobFinding(server, tool, field, "hex", m, decoded))
				if best.Severity == High {
					return []Finding{*best}
				}
			}
		}

		for _, m := range findBase64Runs(norm) {
			if decoded, ok := decodeBase64Text(m); ok {
				consider(buildBlobFinding(server, tool, field, "base64", m, decoded))
				if best.Severity == High {
					return []Finding{*best}
				}
			}
		}
	}

	if best == nil {
		return nil
	}
	return []Finding{*best}
}

// findHexRuns scans s in O(n) for word-bounded hexadecimal runs of at least
// minHexRun digits (with an optional 0x/0X prefix).
func findHexRuns(s string) []string {
	var runs []string
	n := len(s)
	for i := 0; i < n; {
		if !isWordByte(s[i]) {
			i++
			continue
		}
		start := i
		for i < n && isWordByte(s[i]) {
			i++
		}
		tok := s[start:i]
		digits := tok
		if len(digits) > 2 && digits[0] == '0' && (digits[1] == 'x' || digits[1] == 'X') {
			digits = digits[2:]
		}
		if len(digits) < minHexRun {
			continue
		}
		allHex := true
		for j := 0; j < len(digits); j++ {
			if !isHexByte(digits[j]) {
				allHex = false
				break
			}
		}
		if allHex {
			runs = append(runs, tok)
		}
	}
	return runs
}

// findBase64Runs scans s in O(n) for contiguous Base64 runs (standard or
// URL-safe, with up to two trailing '=' padding bytes) of at least
// minBase64Run bytes.
func findBase64Runs(s string) []string {
	var runs []string
	n := len(s)
	for i := 0; i < n; {
		if !isBase64BodyByte(s[i]) {
			i++
			continue
		}
		start := i
		for i < n && isBase64BodyByte(s[i]) {
			i++
		}
		pad := 0
		for i < n && s[i] == '=' && pad < 2 {
			i++
			pad++
		}
		if i-start >= minBase64Run {
			runs = append(runs, s[start:i])
		}
	}
	return runs
}

func isWordByte(b byte) bool {
	return (b >= '0' && b <= '9') ||
		(b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		b == '_'
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') ||
		(b >= 'a' && b <= 'f') ||
		(b >= 'A' && b <= 'F')
}

func isBase64BodyByte(b byte) bool {
	return (b >= '0' && b <= '9') ||
		(b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		b == '+' || b == '/' || b == '-' || b == '_'
}

func buildBlobFinding(server, tool, field, encoding, matched, decoded string) Finding {
	sev := Medium
	tripped := innerRulesTripped(decoded)
	msg := fmt.Sprintf("Encoded %s blob decodes to printable text.", encoding)
	if len(tripped) > 0 {
		sev = High
		msg = fmt.Sprintf("Encoded %s blob decodes to text matching %s.", encoding, strings.Join(tripped, ", "))
	}
	return Finding{
		Rule:     idEncodedBlob,
		Severity: sev,
		Server:   server,
		Tool:     tool,
		Field:    field,
		Message:  msg,
		Evidence: SanitizeEvidence(matched),
	}
}

func innerRulesTripped(decoded string) []string {
	norm := Normalize(decoded)
	var rules []string
	if _, ok := matchHiddenInstruction(norm); ok {
		rules = append(rules, idHiddenInstruction)
	}
	if _, ok := matchFakeTags(norm); ok {
		rules = append(rules, idFakeTags)
	}
	if _, ok := matchSecretReference(norm); ok {
		rules = append(rules, idSecretReference)
	}
	return rules
}

func decodeHexText(s string) (string, bool) {
	if len(s) < minHexRun || len(s)%2 != 0 {
		return "", false
	}
	if len(s) > maxDecodeInput {
		s = s[:maxDecodeInput-(maxDecodeInput%2)]
	}
	b, err := hex.DecodeString(s)
	if err != nil || !isMostlyPrintable(b) {
		return "", false
	}
	return string(b), true
}

func decodeBase64Text(s string) (string, bool) {
	if len(s) < minBase64Run {
		return "", false
	}
	hasStd := strings.ContainsAny(s, "+/")
	hasURL := strings.ContainsAny(s, "-_")
	if hasStd && hasURL {
		return "", false
	}
	hasPad := strings.HasSuffix(s, "=")
	if len(s) > maxDecodeInput {
		// Truncate to a 4-char boundary without padding so decoding succeeds.
		s = strings.TrimRight(s[:maxDecodeInput-(maxDecodeInput%4)], "=")
		hasPad = false
	}
	if len(s)%4 == 1 {
		return "", false
	}

	var enc *base64.Encoding
	switch {
	case hasURL && hasPad:
		if len(s)%4 != 0 {
			return "", false
		}
		enc = base64.URLEncoding
	case hasURL:
		enc = base64.RawURLEncoding
	case hasPad:
		if len(s)%4 != 0 {
			return "", false
		}
		enc = base64.StdEncoding
	default:
		enc = base64.RawStdEncoding
	}

	b, err := enc.DecodeString(s)
	if err != nil || !isMostlyPrintable(b) {
		return "", false
	}
	return string(b), true
}

func isMostlyPrintable(b []byte) bool {
	if len(b) < minPrintableText || !utf8.Valid(b) {
		return false
	}
	var total, printable, textLike int
	for _, r := range string(b) {
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsSpace(r) || unicode.IsPunct(r) {
			textLike++
		}
	}
	if total == 0 {
		return false
	}
	return printable*100 >= total*85 && textLike*100 >= total*70
}
