package jsonrpc

import (
	"errors"
	"strings"
	"testing"
)

func TestDecodeLineRejectsCollidingKeys(t *testing.T) {
	tests := []struct {
		name string
		line string
		ok   bool
	}{
		{"plain request", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a"}}`, true},
		{"distinct nested keys", `{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":1,"b":{"a":2}}}`, true},
		{"same key in sibling objects", `{"jsonrpc":"2.0","id":1,"method":"x","params":[{"a":1},{"a":2}]}`, true},
		{"duplicate method", `{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"ping"}`, false},
		{"case variant of method", `{"jsonrpc":"2.0","id":1,"method":"tools/call","METHOD":"ping"}`, false},
		{"case variant of params", `{"jsonrpc":"2.0","id":1,"method":"x","params":{},"Params":{}}`, false},
		{"long s folds to s", `{"jsonrpc":"2.0","id":1,"method":"x","params":{},"paramſ":{}}`, false},
		{"kelvin sign folds to k", `{"jsonrpc":"2.0","id":1,"method":"x","params":{"k":1,"K":2}}`, false},
		{"nested duplicate", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","arguments":{"p":"x","P":"y"}}}`, false},
		{"duplicate inside batch element", `[{"jsonrpc":"2.0","method":"x","method":"y"}]`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := decodeLine([]byte(tt.line))
			if tt.ok && err != nil {
				t.Fatalf("want ok, got %v", err)
			}
			if !tt.ok && !errors.Is(err, ErrInvalid) {
				t.Fatalf("want ErrInvalid, got %v", err)
			}
		})
	}
}

func TestCheckKeysDepthLimit(t *testing.T) {
	deep := `{"jsonrpc":"2.0","method":"x","params":` + strings.Repeat("[", maxDepth+5) + strings.Repeat("]", maxDepth+5) + `}`
	if _, err := decodeLine([]byte(deep)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("want ErrInvalid for deep nesting, got %v", err)
	}
}
