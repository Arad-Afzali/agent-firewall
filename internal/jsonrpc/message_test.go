package jsonrpc

import (
	"encoding/json"
	"testing"
)

func TestKind(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want Kind
	}{
		{"request number id", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, Request},
		{"request string id", `{"jsonrpc":"2.0","id":"a","method":"ping","params":{}}`, Request},
		{"notification", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, Notification},
		{"response result", `{"jsonrpc":"2.0","id":1,"result":{}}`, Response},
		{"response null result", `{"jsonrpc":"2.0","id":1,"result":null}`, Response},
		{"response error", `{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"bad"}}`, Response},
		{"no version", `{"id":1,"method":"ping"}`, Invalid},
		{"wrong version", `{"jsonrpc":"1.0","id":1,"method":"ping"}`, Invalid},
		{"empty object", `{"jsonrpc":"2.0"}`, Invalid},
		{"id only", `{"jsonrpc":"2.0","id":1}`, Invalid},
		{"result and error", `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":1,"message":"x"}}`, Invalid},
		{"method and result", `{"jsonrpc":"2.0","id":1,"method":"m","result":{}}`, Invalid},
		{"response without id", `{"jsonrpc":"2.0","result":{}}`, Invalid},
		{"empty method", `{"jsonrpc":"2.0","id":1,"method":""}`, Invalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m Message
			if err := json.Unmarshal([]byte(tt.in), &m); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if got := m.Kind(); got != tt.want {
				t.Errorf("Kind() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestKindNil(t *testing.T) {
	var m *Message
	if m.Kind() != Invalid {
		t.Error("nil message should be Invalid")
	}
}

func TestIDKey(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		same bool
	}{
		{"same number", `1`, `1`, true},
		{"number vs string", `1`, `"1"`, false},
		{"two strings", `"a"`, `"b"`, false},
		{"same string", `"afw-1"`, `"afw-1"`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var a, b ID
			if err := json.Unmarshal([]byte(tt.a), &a); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tt.b), &b); err != nil {
				t.Fatal(err)
			}
			if (a.Key() == b.Key()) != tt.same {
				t.Errorf("Key(%s)==Key(%s) is %v, want %v", tt.a, tt.b, !tt.same, tt.same)
			}
		})
	}
}

func TestIDRejects(t *testing.T) {
	for _, in := range []string{`null`, `true`, `{}`, `[1]`} {
		var id ID
		if err := json.Unmarshal([]byte(in), &id); err == nil {
			t.Errorf("id %s accepted, want error", in)
		}
	}
}

func TestIDRoundTrip(t *testing.T) {
	in := `{"jsonrpc":"2.0","id":"x-1","method":"m"}`
	var m Message
	if err := json.Unmarshal([]byte(in), &m); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(&m)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != in {
		t.Errorf("round trip = %s, want %s", out, in)
	}
	if NewStringID("a").Key() != `"a"` || NewNumberID(7).Key() != `7` {
		t.Error("constructors give wrong keys")
	}
}
