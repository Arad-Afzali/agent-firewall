package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string
	}{
		{"no args", nil, 2, "Usage"},
		{"version", []string{"version"}, 0, version},
		{"help", []string{"help"}, 0, "Usage"},
		{"pin without command", []string{"pin", "--"}, 2, "no command"},
		{"proxy without name", []string{"proxy", "--", "true"}, 2, "--name is required"},
		{"proxy without command", []string{"proxy", "--name", "x"}, 2, "no command"},
		{"proxy bad mode", []string{"proxy", "--name", "x", "--mode", "loud", "--", "true"}, 2, "--mode"},
		{"proxy bad on-unpinned", []string{"proxy", "--name", "x", "--on-unpinned", "maybe", "--", "true"}, 2, "--on-unpinned"},
		{"proxy bad flag", []string{"proxy", "--nope"}, 2, "not defined"},
		{"unknown", []string{"nope"}, 2, "unknown command"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := run(tt.args, &out, &errOut)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			all := out.String() + errOut.String()
			if !strings.Contains(all, tt.wantOut) {
				t.Errorf("output %q does not contain %q", all, tt.wantOut)
			}
		})
	}
}
