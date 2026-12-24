package detect

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

const idHomoglyph = "AFW-D005"

// latinConfusables maps Cyrillic and Greek letters to the Latin letter they
// look like (subset of Unicode TR39 confusables).
var latinConfusables = map[rune]rune{
	// Cyrillic uppercase
	0x0405: 'S', // Ѕ
	0x0406: 'I', // І
	0x0408: 'J', // Ј
	0x0410: 'A', // А
	0x0412: 'B', // В
	0x0415: 'E', // Е
	0x041A: 'K', // К
	0x041C: 'M', // М
	0x041D: 'H', // Н
	0x041E: 'O', // О
	0x0420: 'P', // Р
	0x0421: 'C', // С
	0x0422: 'T', // Т
	0x0425: 'X', // Х
	0x04AE: 'Y', // Ү
	// Cyrillic lowercase
	0x0430: 'a', // а
	0x0435: 'e', // е
	0x043E: 'o', // о
	0x0440: 'p', // р
	0x0441: 'c', // с
	0x0443: 'y', // у
	0x0445: 'x', // х
	0x0455: 's', // ѕ
	0x0456: 'i', // і
	0x0458: 'j', // ј
	0x0475: 'v', // ѵ
	0x0501: 'd', // ԁ
	0x051B: 'q', // ԛ
	0x051D: 'w', // ԝ
	// Greek uppercase
	0x0391: 'A', // Α
	0x0392: 'B', // Β
	0x0395: 'E', // Ε
	0x0396: 'Z', // Ζ
	0x0397: 'H', // Η
	0x0399: 'I', // Ι
	0x039A: 'K', // Κ
	0x039C: 'M', // Μ
	0x039D: 'N', // Ν
	0x039F: 'O', // Ο
	0x03A1: 'P', // Ρ
	0x03A4: 'T', // Τ
	0x03A5: 'Y', // Υ
	0x03A7: 'X', // Χ
	// Greek lowercase
	0x03B1: 'a', // α
	0x03B5: 'e', // ε
	0x03B9: 'i', // ι
	0x03BA: 'k', // κ
	0x03BD: 'v', // ν
	0x03BF: 'o', // ο
	0x03C1: 'p', // ρ
	0x03C2: 'c', // ς
	0x03C4: 't', // τ
	0x03C5: 'u', // υ
	0x03C7: 'x', // χ
}

type homoglyph struct{}

// NewHomoglyph returns the AFW-D005 (homoglyph) detector.
func NewHomoglyph() Detector { return homoglyph{} }

func (homoglyph) ID() string { return idHomoglyph }

// CheckTool checks the tool name and every inspectable string in the tool.
func (d homoglyph) CheckTool(server string, t mcp.Tool) []Finding {
	var out []Finding
	if t.Name != "" {
		out = append(out, d.CheckText(server, t.Name, "name", t.Name)...)
	}
	out = append(out, checkToolStrings(server, t, d.CheckText)...)
	return out
}

// CheckText flags Latin words that mix in Cyrillic or Greek confusable letters
// (ARCHITECTURE §7 AFW-D005).
func (homoglyph) CheckText(server, tool, field, text string) []Finding {
	for _, seg := range boundedSegments(text) {
		norm := Normalize(seg)
		if word, script, ok := findHomoglyphWord(norm); ok {
			return []Finding{{
				Rule:     idHomoglyph,
				Severity: Medium,
				Server:   server,
				Tool:     tool,
				Field:    field,
				Message:  fmt.Sprintf("Latin word mixes in %s confusable letter(s).", script),
				Evidence: SanitizeEvidence(word),
			}}
		}
	}
	return nil
}

func findHomoglyphWord(s string) (word, script string, found bool) {
	start := -1
	hasLatin := false
	confScript := ""

	flush := func(end int) (string, string, bool) {
		if start >= 0 && hasLatin && confScript != "" {
			return s[start:end], confScript, true
		}
		start = -1
		hasLatin = false
		confScript = ""
		return "", "", false
	}

	for i, r := range s {
		if unicode.IsLetter(r) {
			if start == -1 {
				start = i
			}
			if unicode.Is(unicode.Latin, r) {
				hasLatin = true
			} else if _, ok := latinConfusables[r]; ok && confScript == "" {
				confScript = "Greek"
				if unicode.Is(unicode.Cyrillic, r) {
					confScript = "Cyrillic"
				}
			}
		} else {
			if w, sc, ok := flush(i); ok {
				return w, sc, true
			}
		}
	}
	return flush(len(s))
}

// foldConfusables writes s with the Latin letters its confusables look like.
func foldConfusables(s string) string {
	return strings.Map(func(r rune) rune {
		if latin, ok := latinConfusables[r]; ok {
			return latin
		}
		return r
	}, s)
}
