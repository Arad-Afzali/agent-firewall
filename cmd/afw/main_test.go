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
		{"not implemented", []string{"scan"}, 1, "not implemented"},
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
