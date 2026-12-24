package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
)

const (
	maxQuestionNameRunes = 80
	maxQuestionArgsRunes = 600
)

// formatQuestion builds the plain-text elicitation prompt for a held call.
// Every field from outside the proxy is treated as hostile: names are
// sanitized and quoted, arguments are compacted with non-printable runes
// escaped and capped, and Markdown links, images and HTML tags are broken so a
// client that renders them cannot load remote images before the user answers.
func formatQuestion(call flow.Call, res flow.Result) string {
	lines := []string{
		"afw: allow this one call?",
		fmt.Sprintf("Tool %s of server %s", quoteName(call.Tool.Name), quoteName(call.Server)),
		"Why it is held: " + sanitizeReason(res.Reason),
	}
	if prov := formatProvenance(res.State); prov != "" {
		lines = append(lines, prov)
	}
	lines = append(lines, "Arguments, written by the model: "+formatArgs(call.Args))
	return strings.Join(lines, "\n")
}

func formatProvenance(s flow.State) string {
	var parts []string
	if len(s.TaintedBy) > 0 {
		parts = append(parts, "Untrusted content came from "+formatSource(s.TaintedBy[0]))
	}
	if len(s.PrivateBy) > 0 {
		prefix := "Private data came from "
		if len(parts) > 0 {
			prefix = "private data from "
		}
		parts = append(parts, prefix+formatSource(s.PrivateBy[0]))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "; ") + "."
}

func formatSource(ev flow.Event) string {
	srv := quoteName(ev.Server)
	if ev.Tool == "" {
		return srv
	}
	return fmt.Sprintf("%s (%s)", srv, quoteName(ev.Tool))
}

func quoteName(s string) string {
	return breakMarkdown(strconv.Quote(pin.Sanitize(s, maxQuestionNameRunes)))
}

func sanitizeReason(s string) string {
	if s == "" {
		return "This call is blocked by policy."
	}
	var b strings.Builder
	for _, r := range s {
		if !unicode.IsPrint(r) {
			r = ' '
		}
		b.WriteRune(r)
	}
	return breakMarkdown(b.String())
}

func breakMarkdown(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "](", "] ("), "<", `\u003c`)
}

func formatArgs(raw json.RawMessage) string {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "{}"
	}
	var compacted bytes.Buffer
	src := string(raw)
	if json.Compact(&compacted, raw) == nil {
		src = compacted.String()
	}
	var out strings.Builder
	total := 0
	prevBracket := false
	emit := func(r rune) {
		if prevBracket && r == '(' {
			if total < maxQuestionArgsRunes {
				out.WriteByte(' ')
			}
			total++
		}
		if total < maxQuestionArgsRunes {
			out.WriteRune(r)
		}
		total++
		prevBracket = r == ']'
	}
	for _, r := range src {
		if unicode.IsPrint(r) && r != '<' { // no <img src=...> either
			emit(r)
			continue
		}
		var esc string
		if r <= 0xffff {
			esc = fmt.Sprintf("\\u%04x", r)
		} else {
			esc = fmt.Sprintf("\\U%08x", r)
		}
		for _, er := range esc {
			emit(er)
		}
	}
	if total > maxQuestionArgsRunes {
		fmt.Fprintf(&out, " (cut, %d characters in all)", total)
	}
	return out.String()
}
