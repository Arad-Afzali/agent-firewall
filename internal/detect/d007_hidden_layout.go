package detect

import (
	"fmt"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

const (
	idHiddenLayout   = "AFW-D007"
	minHiddenWSCount = 20
)

type hiddenLayout struct{}

// NewHiddenLayout returns the AFW-D007 (hidden-layout) detector.
func NewHiddenLayout() Detector { return hiddenLayout{} }

func (hiddenLayout) ID() string { return idHiddenLayout }

func (d hiddenLayout) CheckTool(server string, t mcp.Tool) []Finding {
	return checkToolStrings(server, t, d.CheckText)
}

// CheckText detects >= 20 consecutive newlines or spaces, or non-whitespace
// text following a run of >= 20 whitespace characters (ARCHITECTURE §7 AFW-D007).
func (hiddenLayout) CheckText(server, tool, field, text string) []Finding {
	for _, seg := range boundedSegments(text) {
		// Normalize so Unicode spaces (NBSP, em space, ideographic space) fold
		// to ASCII space and invisible splitters are removed.
		norm := Normalize(seg)
		// Normalize CRLF and lone CR to LF so 10 CRLF pairs count as 10
		// newlines rather than 20 whitespace characters.
		norm = strings.ReplaceAll(norm, "\r\n", "\n")
		norm = strings.ReplaceAll(norm, "\r", "\n")

		if msg, ev, ok := scanHiddenLayout(norm); ok {
			return []Finding{{
				Rule:     idHiddenLayout,
				Severity: Medium,
				Server:   server,
				Tool:     tool,
				Field:    field,
				Message:  msg,
				Evidence: SanitizeEvidence(ev),
			}}
		}
	}
	return nil
}

func scanHiddenLayout(s string) (msg, ev string, found bool) {
	spaceRun, spaceStart := 0, -1
	nlRun, nlStart := 0, -1
	wsRun, wsStart := 0, -1

	excerpt := func(start, end int) string {
		// Include a short window of any text right after the whitespace run.
		tail := end + 32
		if tail > len(s) {
			tail = len(s)
		}
		return s[start:tail]
	}

	for i := 0; i < len(s); i++ {
		b := s[i]
		switch b {
		case ' ':
			if spaceRun == 0 {
				spaceStart = i
			}
			spaceRun++
			nlRun, nlStart = 0, -1
			if wsRun == 0 {
				wsStart = i
			}
			wsRun++
		case '\n':
			if nlRun == 0 {
				nlStart = i
			}
			nlRun++
			spaceRun, spaceStart = 0, -1
			if wsRun == 0 {
				wsStart = i
			}
			wsRun++
		case '\t':
			spaceRun, spaceStart = 0, -1
			nlRun, nlStart = 0, -1
			if wsRun == 0 {
				wsStart = i
			}
			wsRun++
		default:
			if nlRun >= minHiddenWSCount {
				return fmt.Sprintf("Hidden layout with %d consecutive newlines.", nlRun), excerpt(nlStart, i), true
			}
			if spaceRun >= minHiddenWSCount {
				return fmt.Sprintf("Hidden layout with %d consecutive spaces.", spaceRun), excerpt(spaceStart, i), true
			}
			if wsRun >= minHiddenWSCount {
				return fmt.Sprintf("Text hidden after %d whitespace characters.", wsRun), excerpt(wsStart, i), true
			}
			spaceRun, spaceStart = 0, -1
			nlRun, nlStart = 0, -1
			wsRun, wsStart = 0, -1
		}
	}

	if nlRun >= minHiddenWSCount {
		return fmt.Sprintf("Hidden layout with %d consecutive newlines.", nlRun), excerpt(nlStart, len(s)), true
	}
	if spaceRun >= minHiddenWSCount {
		return fmt.Sprintf("Hidden layout with %d consecutive spaces.", spaceRun), excerpt(spaceStart, len(s)), true
	}
	return "", "", false
}
