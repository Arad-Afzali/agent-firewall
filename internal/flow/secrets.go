package flow

import (
	"regexp"
	"strings"
	"unicode"
)

type secretPattern struct {
	kind string
	re   *regexp.Regexp
}

const awsKind = "an AWS access key"

var awsKey = regexp.MustCompile(`(?:AKIA|ASIA)[A-Z0-9]{16}`)

// Patterns omit a leading word boundary so secrets embedded inside URLs,
// headers or key=value pairs are still caught.
var secretPatterns = []secretPattern{
	{
		kind: awsKind,
		re:   awsKey,
	},
	{
		kind: "a GitHub token",
		re:   regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})`),
	},
	{
		kind: "a private key",
		re:   regexp.MustCompile(`-----BEGIN[A-Z0-9 _-]{0,40}PRIVATE ?KEY(?: ?BLOCK)?-----`),
	},
	{
		kind: "a JWT",
		re:   regexp.MustCompile(`eyJ[A-Za-z0-9_-]{7,}\.eyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{10,}`),
	},
}

// findSecretInArgs scans every argument string and key for known secret
// shapes. It returns only the kind of secret, never the matched text.
func findSecretInArgs(items []argString) (string, bool) {
	for _, item := range items {
		if kind, ok := matchSecret(item.value); ok {
			return kind, true
		}
	}
	return "", false
}

// matchSecret also looks at s with percent-escapes decoded and with spaces and
// invisible characters removed, the cheap ways to split a key.
func matchSecret(s string) (string, bool) {
	decoded := percentDecodeTolerant(s)
	for _, text := range []string{s, decoded} {
		if kind, ok := matchSecretRaw(text); ok {
			return kind, true
		}
	}
	joined := stripSpaceAndFormat(decoded)
	kind, ok := matchSecretRaw(joined)
	// Without spaces a headline such as "ASIA PACIFIC MARKET REVENUE" looks
	// like an AWS key. Nearly all real ones have a digit.
	if ok && kind == awsKind && !awsWithDigit(joined) {
		return "", false
	}
	return kind, ok
}

func awsWithDigit(s string) bool {
	for _, m := range awsKey.FindAllString(s, -1) {
		if strings.ContainsAny(m, "0123456789") {
			return true
		}
	}
	return false
}

func matchSecretRaw(s string) (string, bool) {
	for _, p := range secretPatterns {
		if p.re.MatchString(s) {
			return p.kind, true
		}
	}
	return "", false
}

// percentDecodeTolerant decodes every valid %XX sequence and leaves malformed
// percent signs intact so a stray '%' cannot disable secret scanning.
func percentDecodeTolerant(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := fromHex(s[i+1])
			lo, ok2 := fromHex(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func stripSpaceAndFormat(s string) string {
	var b strings.Builder
	changed := false
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) {
			changed = true
			continue
		}
		b.WriteRune(r)
	}
	if !changed {
		return s
	}
	return b.String()
}
