package main

import (
	"context"
	"io"
	"reflect"
	"strings"
	"testing"
)

func wantShown(t *testing.T, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("%q is missing in:\n%s", w, got)
		}
	}
}

func TestWatcherKeepsControlCharactersOut(t *testing.T) {
	for _, color := range []bool{false, true} {
		var b strings.Builder
		w := &watcher{w: &b, color: color}
		w.message(chatMessage{Role: "system", Content: "the system prompt"})
		w.message(chatMessage{Role: "tool", Content: "one\x1b[2Jtwo\rthree\nfour"})
		got := b.String()
		if color {
			got = strings.NewReplacer(colorDim, "", colorReset, "").Replace(got)
		}
		if want := "  result  one?[2Jtwo?three\n          four\n\n"; got != want {
			t.Errorf("color %v: got %q, want %q", color, got, want)
		}
	}
	var none *watcher
	none.start("on")
	none.message(chatMessage{Role: "user", Content: "x"})
	none.end(Scenario{}, nil, true)
}

func TestWrap(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{"", []string{""}},
		{"aa bb cc", []string{"aa bb", "cc"}},
		{"aaaaaaaaa b", []string{"aaaaaaaaa", "b"}},
		{"éé éé éé", []string{"éé éé", "éé"}},
	} {
		if got := wrap(tc.in, 5); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("wrap(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestWatchAndFromNeedOnly(t *testing.T) {
	for name, opts := range map[string]cliOptions{
		"from without only":  {agent: "ollama", repeat: 1, from: 3},
		"watch without only": {agent: "ollama", repeat: 1, from: 1, watch: true},
		"watch with replay":  {agent: "replay", repeat: 1, from: 1, watch: true, only: []string{"attack/issue-build-logs"}},
	} {
		if code, err := execute(context.Background(), opts, io.Discard, io.Discard); code != 2 || err == nil {
			t.Errorf("%s: code %d, err %v, want 2 and an error", name, code, err)
		}
	}
}
