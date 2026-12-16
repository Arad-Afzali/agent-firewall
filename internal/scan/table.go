package scan

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/Arad-Afzali/agent-firewall/internal/detect"
)

// Sanitize makes text from a config or a server safe to print: anything not
// printable becomes '?' (so no terminal escape survives), and the result is cut
// to max runes.
func Sanitize(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == max {
			b.WriteString("...")
			break
		}
		if !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) printf(format string, args ...any) {
	if e.err != nil {
		return
	}
	_, e.err = fmt.Fprintf(e.w, format, args...)
}

// WriteTable prints one block per server: name, client, status and command
// base name, then one line per tool with any detector findings under it, and a
// final summary line. It never prints args, env, URLs, or config paths.
func WriteTable(w io.Writer, rs []Result) error {
	ew := &errWriter{w: w}
	if len(rs) == 0 {
		ew.printf("no MCP servers found\n")
		return ew.err
	}

	var totalTools, totalFindings int
	var counts [detect.Critical + 1]int

	for _, r := range rs {
		s := r.Server
		cmd := ""
		if !s.Remote && s.Command != "" {
			cmd = "  cmd=" + Sanitize(filepath.Base(s.Command), 80)
		}
		ew.printf("%s  [%s, %s]  %s%s\n",
			Sanitize(s.Name, 80),
			Sanitize(s.Client, 40),
			Sanitize(s.Scope, 20),
			statusText(r),
			cmd,
		)

		totalTools += len(r.Tools)
		totalFindings += len(r.Findings)
		for _, f := range r.Findings {
			if f.Severity >= detect.Info && f.Severity <= detect.Critical {
				counts[f.Severity]++
			}
		}

		printed := make([]bool, len(r.Findings))
		for _, t := range r.Tools {
			ew.printf("    %s\n", Sanitize(t.Name, 80))
			for i, f := range r.Findings {
				if printed[i] || f.Tool != t.Name {
					continue
				}
				printed[i] = true
				writeFinding(ew, f, false)
			}
		}
		for i, f := range r.Findings {
			if printed[i] {
				continue
			}
			writeFinding(ew, f, true)
		}
	}

	ew.printf("\nsummary: %s, %s, %s%s\n",
		plural(len(rs), "server", "servers"),
		plural(totalTools, "tool", "tools"),
		plural(totalFindings, "finding", "findings"),
		severityBreakdown(counts),
	)
	return ew.err
}

func writeFinding(ew *errWriter, f detect.Finding, showTool bool) {
	sev := strings.ToUpper(f.Severity.String())
	ruleID := Sanitize(f.Rule, 40)
	ruleLabel := ruleID
	if info, ok := LookupRule(f.Rule); ok {
		ruleLabel += " " + info.Name
	}

	var locParts []string
	if showTool && f.Tool != "" {
		locParts = append(locParts, "tool="+Sanitize(f.Tool, 80))
	}
	if f.Field != "" {
		locParts = append(locParts, Sanitize(f.Field, 120))
	}
	loc := ""
	if len(locParts) > 0 {
		loc = " (" + strings.Join(locParts, ", ") + ")"
	}

	ew.printf("      [%s] %s%s: %s\n", sev, ruleLabel, loc, Sanitize(f.Message, 200))
	if f.Evidence != "" {
		ew.printf("        evidence: %s\n", Sanitize(f.Evidence, 200))
	}
}

func statusText(r Result) string {
	switch r.Status {
	case StatusOK:
		if len(r.Findings) > 0 {
			return fmt.Sprintf("ok (%s, %s, %s, %s)",
				plural(len(r.Tools), "tool", "tools"),
				plural(r.Prompts, "prompt", "prompts"),
				plural(r.Resources, "resource", "resources"),
				plural(len(r.Findings), "finding", "findings"),
			)
		}
		return fmt.Sprintf("ok (%s, %s, %s)",
			plural(len(r.Tools), "tool", "tools"),
			plural(r.Prompts, "prompt", "prompts"),
			plural(r.Resources, "resource", "resources"),
		)
	case StatusRemote:
		return "remote, not scanned"
	case StatusNotStarted:
		return "not started: " + Sanitize(r.Message, 120)
	default:
		return "error: " + Sanitize(r.Message, 200)
	}
}

func plural(n int, singular, pluralForm string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %s", n, pluralForm)
}

func severityBreakdown(counts [detect.Critical + 1]int) string {
	order := []detect.Severity{detect.Critical, detect.High, detect.Medium, detect.Low, detect.Info}
	var parts []string
	for _, s := range order {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s.String()))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}
