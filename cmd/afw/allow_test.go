package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

func setupPendingApproval(t *testing.T, server, tool string) (*flow.Approvals, string, flow.Call, flow.Verdict) {
	t.Helper()
	approvals, err := flow.NewApprovals(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	call := flow.Call{Server: server, Tool: mcp.Tool{Name: tool}, Args: json.RawMessage(`{"x":1}`)}
	v := flow.Verdict{Action: flow.Ask, Rules: []string{"trifecta"}, Reason: "Needs\x1b[31m approval."}
	id, err := approvals.Ask("s-cli", call, v)
	if err != nil {
		t.Fatal(err)
	}
	return approvals, id, call, v
}

func TestAllowUsageAndNonTerminal(t *testing.T) {
	approvals, id, _, _ := setupPendingApproval(t, "web", "post")

	tests := []struct {
		name       string
		args       []string
		isTerm     bool
		wantCode   int
		wantStderr string
	}{
		{"help flag", []string{"-h"}, false, 0, "usage: afw allow"},
		{"no args", nil, true, 2, "expected one approval ID"},
		{"two args", []string{id, "extra"}, true, 2, "expected one approval ID"},
		{"unknown flag", []string{"--yes", id}, true, 2, "not defined"},
		{"non-terminal stdin refused", []string{id}, false, 1, "interactive terminal"},
		{"invalid id", []string{"../etc/passwd"}, true, 1, "invalid approval id"},
		{"unknown id", []string{"deadbeef"}, true, 1, "read approval"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := allowMain(tc.args, strings.NewReader("y\n"), tc.isTerm, &out, &errOut, approvals, audit.Discard)
			if code != tc.wantCode {
				t.Errorf("code = %d, want %d (stderr=%q)", code, tc.wantCode, errOut.String())
			}
			if !strings.Contains(errOut.String(), tc.wantStderr) {
				t.Errorf("stderr %q missing %q", errOut.String(), tc.wantStderr)
			}
		})
	}
}

func TestAllowPromptResponsesAndAudit(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		wantCode   int
		wantAccept bool
	}{
		{"lowercase y", "y\n", 0, true},
		{"uppercase YES", "  YES \n", 0, true},
		{"default empty", "\n", 1, false},
		{"no", "n\n", 1, false},
		{"other text", "yep\n", 1, false},
		{"eof", "", 1, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			approvals, id, call, v := setupPendingApproval(t, "srv\x07", "tool\nname")
			logPath := filepath.Join(t.TempDir(), "audit.jsonl")
			logger, err := audit.Open(logPath)
			if err != nil {
				t.Fatal(err)
			}
			defer logger.Close()

			var out, errOut bytes.Buffer
			code := allowMain([]string{id}, strings.NewReader(tc.input), true, &out, &errOut, approvals, logger)
			if code != tc.wantCode {
				t.Fatalf("code = %d, want %d (out=%q err=%q)", code, tc.wantCode, out.String(), errOut.String())
			}

			// Verify sanitized display and prompt.
			text := out.String()
			for _, want := range []string{"Server: srv?", "Tool:   tool?name", "Reason: Needs?[31m approval.", "10 minutes", "Allow this call once? [y/N]"} {
				if !strings.Contains(text, want) {
					t.Errorf("stdout missing %q:\n%s", want, text)
				}
			}

			ok, err := approvals.Take("s-cli", call, v)
			if err != nil || ok != tc.wantAccept {
				t.Errorf("Take = (%v, %v), want %v", ok, err, tc.wantAccept)
			}

			b, _ := os.ReadFile(logPath)
			if tc.wantAccept {
				var ev struct {
					Event  string `json:"event"`
					Server string `json:"server"`
					Tool   string `json:"tool"`
					Rule   string `json:"rule"`
				}
				if err := json.Unmarshal(bytes.TrimSpace(b), &ev); err != nil {
					t.Fatalf("audit parse: %v (%q)", err, string(b))
				}
				if ev.Event != "call.approved" || ev.Server != "srv\x07" || ev.Tool != "tool\nname" || ev.Rule != "trifecta" {
					t.Errorf("audit event = %+v", ev)
				}
			} else if len(bytes.TrimSpace(b)) != 0 {
				t.Errorf("unexpected audit log on rejection: %q", string(b))
			}
		})
	}
}

func TestIsTerminalFileAndMainDispatch(t *testing.T) {
	if isTerminalFile(strings.NewReader("y\n")) {
		t.Error("strings.Reader reported as terminal")
	}
	f, err := os.CreateTemp(t.TempDir(), "not-tty")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if isTerminalFile(f) {
		t.Error("regular file reported as terminal")
	}
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	if isTerminalFile(devNull) {
		t.Error("/dev/null reported as terminal")
	}

	var out, errOut bytes.Buffer
	if code := run([]string{"help"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "afw allow ID") {
		t.Errorf("help code=%d out=%q", code, out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"allow"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "usage: afw allow") {
		t.Errorf("run allow no args code=%d err=%q", code, errOut.String())
	}
}
