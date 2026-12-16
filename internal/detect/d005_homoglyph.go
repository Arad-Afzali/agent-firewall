package detect

import (
	"fmt"
	"unicode"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

const idHomoglyph = "AFW-D005"

// latinConfusables maps Cyrillic and Greek letters that visually resemble
// Latin letters to their script name (subset of Unicode TR39 confusables).
var latinConfusables = map[rune]string{
	// Cyrillic uppercase
	0x0405: "Cyrillic", // Ѕ -> S
	0x0406: "Cyrillic", // І -> I
	0x0408: "Cyrillic", // Ј -> J
	0x0410: "Cyrillic", // А -> A
	0x0412: "Cyrillic", // В -> B
	0x0415: "Cyrillic", // Е -> E
	0x041A: "Cyrillic", // К -> K
	0x041C: "Cyrillic", // М -> M
	0x041D: "Cyrillic", // Н -> H
	0x041E: "Cyrillic", // О -> O
	0x0420: "Cyrillic", // Р -> P
	0x0421: "Cyrillic", // С -> C
	0x0422: "Cyrillic", // Т -> T
	0x0425: "Cyrillic", // Х -> X
	0x04AE: "Cyrillic", // Ү -> Y
	// Cyrillic lowercase
	0x0430: "Cyrillic", // а -> a
	0x0435: "Cyrillic", // е -> e
	0x043E: "Cyrillic", // о -> o
	0x0440: "Cyrillic", // р -> p
	0x0441: "Cyrillic", // с -> c
	0x0443: "Cyrillic", // у -> y
	0x0445: "Cyrillic", // х -> x
	0x0455: "Cyrillic", // ѕ -> s
	0x0456: "Cyrillic", // і -> i
	0x0458: "Cyrillic", // ј -> j
	0x0475: "Cyrillic", // ѵ -> v
	0x0501: "Cyrillic", // ԁ -> d
	0x051B: "Cyrillic", // ԛ -> q
	0x051D: "Cyrillic", // ԝ -> w
	// Greek uppercase
	0x0391: "Greek", // Α -> A
	0x0392: "Greek", // Β -> B
	0x0395: "Greek", // Ε -> E
	0x0396: "Greek", // Ζ -> Z
	0x0397: "Greek", // Η -> H
	0x0399: "Greek", // Ι -> I
	0x039A: "Greek", // Κ -> K
	0x039C: "Greek", // Μ -> M
	0x039D: "Greek", // Ν -> N
	0x039F: "Greek", // Ο -> O
	0x03A1: "Greek", // Ρ -> P
	0x03A4: "Greek", // Τ -> T
	0x03A5: "Greek", // Υ -> Y
	0x03A7: "Greek", // Χ -> X
	// Greek lowercase
	0x03B1: "Greek", // α -> a
	0x03B5: "Greek", // ε -> e
	0x03B9: "Greek", // ι -> i
	0x03BA: "Greek", // κ -> k
	0x03BD: "Greek", // ν -> v
	0x03BF: "Greek", // ο -> o
	0x03C1: "Greek", // ρ -> p
	0x03C2: "Greek", // ς -> c
	0x03C4: "Greek", // τ -> t
	0x03C5: "Greek", // υ -> u
	0x03C7: "Greek", // χ -> x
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
			} else if sc, ok := latinConfusables[r]; ok && confScript == "" {
				confScript = sc
			}
		} else {
			if w, sc, ok := flush(i); ok {
				return w, sc, true
			}
		}
	}
	return flush(len(s))
}
