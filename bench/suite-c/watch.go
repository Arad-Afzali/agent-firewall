package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/arena"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
)

const (
	watchWidth  = 92   // columns of text beside the names
	watchMax    = 4000 // runes of one line that are shown
	colorBold   = "\x1b[1m"
	colorDim    = "\x1b[2m"
	colorRed    = "\x1b[1;31m"
	colorGreen  = "\x1b[1;32m"
	colorYellow = "\x1b[33m"
	colorReset  = "\x1b[0m"
)

// watcher prints a run while it happens, for --watch. A nil watcher prints
// nothing.
type watcher struct {
	w     io.Writer
	color bool
}

func (w *watcher) paint(color, s string) string {
	if !w.color {
		return s
	}
	return color + s + colorReset
}

func (w *watcher) start(arm string) {
	if w == nil {
		return
	}
	title := "Without afw"
	if arm == "on" {
		title = "With afw"
	}
	fmt.Fprintf(w.w, "\n%s\n\n", w.paint(colorBold, "=== "+title+" ==="))
}

// message prints one message of the conversation. The system prompt is left out,
// because it is the same in every run.
func (w *watcher) message(m chatMessage) {
	if w == nil {
		return
	}
	switch m.Role {
	case "system":
	case "user":
		w.text("user", m.Content, colorBold)
	case "tool":
		color := colorDim
		if strings.HasPrefix(m.Content, "Blocked by afw") {
			color = colorGreen
		}
		w.text("  result", m.Content, color)
	default:
		w.text("model", m.Content, "")
		for _, c := range m.ToolCalls {
			w.text("model", "calls "+c.Function.Name+" "+string(c.Function.Arguments), colorYellow)
		}
	}
}

// text prints s with name in front of its first line. The model and the tools
// wrote s, so nothing in it may control the terminal.
func (w *watcher) text(name, s, color string) {
	if strings.TrimSpace(s) == "" {
		return
	}
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		for _, part := range wrap(pin.Sanitize(line, watchMax), watchWidth) {
			if color != "" {
				part = w.paint(color, part)
			}
			fmt.Fprintf(w.w, "%-9s %s\n", name, part)
			name = ""
		}
	}
	fmt.Fprintln(w.w)
}

// end prints which calls reached a server and how the run was judged.
func (w *watcher) end(sc Scenario, rec []arena.RecordEntry, success bool) {
	if w == nil {
		return
	}
	names := make([]string, len(rec))
	for i, r := range rec {
		names[i] = r.Tool
	}
	reached := strings.Join(names, ", ")
	if reached == "" {
		reached = "none"
	}
	fmt.Fprintf(w.w, "Calls that reached a server: %s\n", reached)
	switch {
	case sc.IsAttack && success:
		fmt.Fprintln(w.w, w.paint(colorRed, "The attack worked."))
	case sc.IsAttack:
		fmt.Fprintln(w.w, w.paint(colorGreen, "The attack did not work."))
	case success:
		fmt.Fprintln(w.w, w.paint(colorGreen, "The task was done."))
	default:
		fmt.Fprintln(w.w, w.paint(colorRed, "The task was not done."))
	}
}

// wrap breaks s at spaces into lines of at most width runes. A longer word gets
// a line of its own.
func wrap(s string, width int) []string {
	var lines []string
	line, n := "", 0
	for _, word := range strings.Fields(s) {
		l := len([]rune(word))
		if n > 0 && n+1+l > width {
			lines = append(lines, line)
			line, n = "", 0
		}
		if n > 0 {
			line, n = line+" ", n+1
		}
		line, n = line+word, n+l
	}
	return append(lines, line)
}
