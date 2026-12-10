package jsonrpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrInvalid marks a line that is not valid JSON-RPC 2.0. Test for it with
// errors.Is.
var ErrInvalid = errors.New("jsonrpc: invalid message")

// Kind says what role a Message plays.
type Kind int

// The kinds of message.
const (
	Invalid      Kind = iota // not a well-formed JSON-RPC message
	Request                  // method and id
	Notification             // method, no id
	Response                 // id and exactly one of result or error, no method
)

// String returns the kind's name.
func (k Kind) String() string {
	switch k {
	case Request:
		return "request"
	case Notification:
		return "notification"
	case Response:
		return "response"
	}
	return "invalid"
}

// Error is the error object of a response.
type Error struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// Message is one JSON-RPC message. Params, Result and Error.Data stay raw so
// that a re-encode loses nothing.
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *ID             `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// UnmarshalJSON decodes a message. It exists because encoding/json turns
// "id":null into a nil pointer, which would make a request with a null id
// look like a notification. Here a null id is an error instead.
func (m *Message) UnmarshalJSON(b []byte) error {
	type plain Message // no methods, so no recursion
	aux := struct {
		*plain
		ID json.RawMessage `json:"id"`
	}{plain: (*plain)(m)}
	*m = Message{}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	if aux.ID != nil {
		var id ID
		if err := id.UnmarshalJSON(aux.ID); err != nil {
			return err
		}
		m.ID = &id
	}
	return nil
}

// Kind classifies the message. A message that does not declare version "2.0"
// is Invalid.
func (m *Message) Kind() Kind {
	if m == nil || m.JSONRPC != "2.0" {
		return Invalid
	}
	hasResult := len(m.Result) > 0
	hasError := m.Error != nil
	if m.Method != "" {
		if hasResult || hasError {
			return Invalid
		}
		if m.ID != nil {
			return Request
		}
		return Notification
	}
	if m.ID != nil && hasResult != hasError {
		return Response
	}
	return Invalid
}

// decodeLine parses one line as a message or a batch (a non-empty array of
// messages). Every message must be valid, otherwise the whole line is
// ErrInvalid: a server may read a half-valid line more loosely than we do.
// Lines with colliding keys are ErrInvalid too (see checkKeys).
func decodeLine(line []byte) ([]*Message, error) {
	trimmed := bytes.TrimSpace(line)
	if err := checkKeys(trimmed); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var batch []*Message
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		if len(batch) == 0 {
			return nil, fmt.Errorf("%w: empty batch", ErrInvalid)
		}
		for i, m := range batch {
			if m.Kind() == Invalid {
				return nil, fmt.Errorf("%w: batch element %d", ErrInvalid, i)
			}
		}
		return batch, nil
	}
	var m Message
	if err := json.Unmarshal(trimmed, &m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if m.Kind() == Invalid {
		return nil, fmt.Errorf("%w: not a request, notification or response", ErrInvalid)
	}
	return []*Message{&m}, nil
}
