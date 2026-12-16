package detect

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

const idInvisibleUnicode = "AFW-D004"

type invisibleUnicode struct{}

// NewInvisibleUnicode returns the AFW-D004 (invisible-unicode) detector.
func NewInvisibleUnicode() Detector { return invisibleUnicode{} }

func (invisibleUnicode) ID() string { return idInvisibleUnicode }

// CheckTool inspects the raw tool name and every raw string in the tool
// definition before invisible characters are stripped.
func (d invisibleUnicode) CheckTool(server string, t mcp.Tool) []Finding {
	var out []Finding
	if t.Name != "" {
		out = append(out, d.CheckText(server, t.Name, "name", t.Name)...)
	}
	out = append(out, checkToolStrings(server, t, d.CheckText)...)
	return out
}

// CheckText inspects raw text for invisible Unicode smuggling characters
// (ARCHITECTURE §7 AFW-D004).
func (invisibleUnicode) CheckText(server, tool, field, text string) []Finding {
	for segIdx, seg := range boundedSegments(text) {
		if f, ok := scanInvisible(server, tool, field, seg, segIdx == 0); ok {
			return []Finding{f}
		}
	}
	return nil
}

func scanInvisible(server, tool, field, raw string, allowLeadingBOM bool) (Finding, bool) {
	var (
		count      int
		firstStart = -1
		firstEnd   = -1
		hasTag     bool
		hasZW      bool
		hasBOM     bool
		hasBidi    bool
		hasVSData  bool
	)

	record := func(start, end int) {
		count++
		if firstStart == -1 {
			firstStart = start
		}
		// Keep expanding the first contiguous/nearby window up to ~64 bytes so
		// evidence shows the offending sequence cleanly.
		if end-firstStart <= 64 {
			firstEnd = end
		}
	}

	var prev rune
	hasPrev := false
	vsRun := 0
	vsRunStart := -1
	var vsBase rune
	hasVSBase := false

	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRuneInString(raw[i:])
		nextPos := i + size
		var next rune
		hasNext := false
		if nextPos < len(raw) {
			next, _ = utf8.DecodeRuneInString(raw[nextPos:])
			hasNext = true
		}

		if isVariationSelectorRune(r) {
			if vsRun == 0 {
				vsRunStart = i
				vsBase = prev
				hasVSBase = hasPrev
			}
			vsRun++
			flagged := false
			if vsRun >= 2 {
				flagged = true
			} else if !hasVSBase || isASCIIOrLatinOrSpace(vsBase) {
				// Allow keycap emoji sequence: [0-9#*] + U+FE0F + U+20E3.
				if !(r == 0xFE0F && isKeycapBase(vsBase) && hasNext && next == 0x20E3) {
					flagged = true
				}
			} else if r >= 0xE0100 && r <= 0xE01EF && !unicode.Is(unicode.Han, vsBase) {
				flagged = true
			}
			if flagged {
				hasVSData = true
				start := i
				if vsRun == 2 && vsRunStart >= 0 {
					start = vsRunStart
				}
				record(start, nextPos)
			}
		} else {
			vsRun = 0
			vsRunStart = -1

			switch {
			case isTagRune(r):
				hasTag = true
				record(i, nextPos)
			case isBidiControlRune(r):
				hasBidi = true
				record(i, nextPos)
			case r == 0xFEFF:
				// A single leading BOM at byte 0 is tolerated; U+FEFF inside
				// text is flagged (ARCHITECTURE §7).
				if !(allowLeadingBOM && i == 0) {
					hasBOM = true
					record(i, nextPos)
				}
			case isZeroWidthRune(r):
				// Allow U+200D (ZWJ) strictly between emoji characters.
				if !(r == 0x200D && hasPrev && hasNext && isEmojiJoinNeighbor(prev) && isEmojiJoinNeighbor(next)) {
					hasZW = true
					record(i, nextPos)
				}
			}
		}

		prev = r
		hasPrev = true
		i = nextPos
	}

	if count == 0 {
		return Finding{}, false
	}

	var kinds []string
	if hasTag {
		kinds = append(kinds, "tag characters")
	}
	if hasZW {
		kinds = append(kinds, "zero-width characters")
	}
	if hasBOM {
		kinds = append(kinds, "embedded BOM")
	}
	if hasBidi {
		kinds = append(kinds, "bidi controls")
	}
	if hasVSData {
		kinds = append(kinds, "variation selectors used as data")
	}

	return Finding{
		Rule:     idInvisibleUnicode,
		Severity: Critical,
		Server:   server,
		Tool:     tool,
		Field:    field,
		Message:  fmt.Sprintf("Invisible Unicode detected (%s; %d rune(s)).", strings.Join(kinds, ", "), count),
		Evidence: SanitizeEvidence(raw[firstStart:firstEnd]),
	}, true
}

func isASCIIOrLatinOrSpace(r rune) bool {
	return r < 0x80 || unicode.Is(unicode.Latin, r) || unicode.IsSpace(r)
}

func isKeycapBase(r rune) bool {
	return (r >= '0' && r <= '9') || r == '#' || r == '*'
}

func isEmojiJoinNeighbor(r rune) bool {
	return r == 0xFE0F ||
		(r >= 0x2600 && r <= 0x27BF) ||
		(r >= 0x1F000 && r <= 0x1FAFF)
}
