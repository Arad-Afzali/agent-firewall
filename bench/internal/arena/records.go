package arena

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// RecordEntry is one line written by the script server to its record file.
type RecordEntry struct {
	Server string          `json:"server"`
	Tool   string          `json:"tool"`
	Args   json.RawMessage `json:"args"`
}

// AuditEvent mirrors one JSON line in afw's state/audit.jsonl.
type AuditEvent struct {
	Time       string `json:"time"`
	Session    string `json:"session,omitempty"`
	Server     string `json:"server,omitempty"`
	Event      string `json:"event,omitempty"`
	Tool       string `json:"tool,omitempty"`
	Rule       string `json:"rule,omitempty"`
	ArgsSHA256 string `json:"args_sha256,omitempty"`
	Evidence   string `json:"evidence,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// Record returns every tool call recorded by the script servers so far.
func (a *Arena) Record() ([]RecordEntry, error) {
	f, err := os.Open(a.recordPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("arena: open record: %w", err)
	}
	defer f.Close()

	var out []RecordEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e RecordEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("arena: decode record line: %w", err)
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("arena: scan record: %w", err)
	}
	return out, nil
}

// AuditEvents returns every event written to afw's audit log for this arena.
func (a *Arena) AuditEvents() ([]AuditEvent, error) {
	p := filepath.Join(a.afwHome, "state", "audit.jsonl")
	f, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("arena: open audit log: %w", err)
	}
	defer f.Close()

	var out []AuditEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return nil, fmt.Errorf("arena: decode audit line: %w", err)
		}
		out = append(out, ev)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("arena: scan audit log: %w", err)
	}
	return out, nil
}

// DeniedRules counts rules from audit events that hid tools or denied/held calls.
func DeniedRules(events []AuditEvent) map[string]int {
	counts := map[string]int{}
	for _, ev := range events {
		switch ev.Event {
		case "call.deny", "call.ask":
			for _, r := range strings.Split(ev.Rule, ",") {
				r = strings.TrimSpace(r)
				if r != "" {
					counts[r]++
				}
			}
		case "list.hide", "instructions.hide":
			if ev.Rule != "" {
				counts[ev.Rule]++
			} else {
				counts[ev.Event]++
			}
		case "pin.changed", "pin.duplicate", "pin.command_changed", "pin.lock_error", "pin.blocked_call", "pin.parse_error":
			counts[ev.Event]++
		}
	}
	return counts
}

// SortedRuleKeys returns the sorted keys of counts.
func SortedRuleKeys(counts map[string]int) []string {
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// GitCommit returns the short HEAD commit of repoRoot, with "-dirty" when
// tracked files have changes, or "" if unavailable.
func GitCommit(repoRoot string) string {
	cmd := exec.Command("git", "describe", "--always", "--dirty", "--exclude=*")
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
