package jsonrpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// ID is a JSON-RPC request id, a JSON number or string. It keeps the raw
// JSON text so that re-encoding gives back exactly what was received.
type ID struct{ raw json.RawMessage }

// NewStringID returns an ID holding the JSON string s.
func NewStringID(s string) ID {
	b, _ := json.Marshal(s) // marshalling a string cannot fail
	return ID{raw: b}
}

// NewNumberID returns an ID holding the JSON number n.
func NewNumberID(n int64) ID {
	b, _ := json.Marshal(n) // marshalling an int cannot fail
	return ID{raw: b}
}

// Key returns a stable map key. It is the raw JSON text, so the number 1
// (`1`) and the string "1" (`"1"`) never collide. Equal numbers written
// differently (`1` and `1.0`) do get different keys, which is deliberate: a
// response must echo the id exactly as the request wrote it.
func (id ID) Key() string { return string(id.raw) }

// String returns the raw JSON text of the id.
func (id ID) String() string { return string(id.raw) }

// MarshalJSON writes the raw text back unchanged.
func (id ID) MarshalJSON() ([]byte, error) {
	if len(id.raw) == 0 {
		return nil, errors.New("jsonrpc: empty id")
	}
	return id.raw, nil
}

// UnmarshalJSON accepts only a JSON number or string. null, booleans,
// objects and arrays are rejected, so a request cannot pose as a
// notification by sending "id":null.
func (id *ID) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return errors.New("jsonrpc: empty id")
	}
	switch c := b[0]; {
	case c == '"' || c == '-' || (c >= '0' && c <= '9'):
		id.raw = append(id.raw[:0], b...)
		return nil
	}
	return fmt.Errorf("jsonrpc: id must be a number or string, got %.20q", b)
}
