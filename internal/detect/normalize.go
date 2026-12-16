package detect

import (
	"strings"

	"golang.org/x/text/unicode/norm"
)

// Normalize applies NFKC normalisation and strips invisible characters so
// smuggling cannot split a phrase across code points (ARCHITECTURE §7).
// Letter case is preserved so case-sensitive rules (such as Base64 decoding)
// can also consume normalized text.
func Normalize(s string) string {
	if s == "" || isASCII(s) {
		return s
	}
	nfkc := norm.NFKC.String(s)
	return stripInvisible(nfkc)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// stripInvisible removes invisible format, tag, zero-width, bidi control, and
// variation selector runes.
func stripInvisible(s string) string {
	hasInv := false
	for _, r := range s {
		if isInvisibleRune(r) {
			hasInv = true
			break
		}
	}
	if !hasInv {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if !isInvisibleRune(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// isInvisibleRune reports whether r is an invisible character stripped during
// normalization (tag characters, zero-width characters, bidi controls, soft
// hyphen, BOM, Hangul fillers, and variation selectors).
func isInvisibleRune(r rune) bool {
	return isTagRune(r) ||
		isZeroWidthRune(r) ||
		r == 0xFEFF ||
		isBidiControlRune(r) ||
		isVariationSelectorRune(r) ||
		r == 0x00AD || // soft hyphen
		r == 0x034F || // combining grapheme joiner
		r == 0x061C || // Arabic letter mark
		r == 0x115F || // Hangul Choseong filler
		r == 0x1160 || // Hangul Jungseong filler
		r == 0x180E || // Mongolian vowel separator
		r == 0x3164 // Hangul filler
}

func isTagRune(r rune) bool {
	return r >= 0xE0000 && r <= 0xE007F
}

func isZeroWidthRune(r rune) bool {
	return (r >= 0x200B && r <= 0x200F) || (r >= 0x2060 && r <= 0x2064)
}

func isBidiControlRune(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

func isVariationSelectorRune(r rune) bool {
	return (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF)
}
