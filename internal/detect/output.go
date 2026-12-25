package detect

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// CheckResult runs every detector in ds on every inspectable string of a tool
// output. If the output exceeds the walk limits and ds includes AFW-D012, an
// oversize finding is added so inspection fails closed.
func CheckResult(ds []Detector, server, tool string, r mcp.CallToolResult) []Finding {
	return checkOutput(ds, server, tool, func(w *walker) { w.walkResult(r) })
}

// CheckRawResult is CheckResult on an undecoded tools/call result. It also
// reads the fields mcp.CallToolResult does not know, such as toolResult from
// older protocol versions, because a client may show them to the model. An
// error means the result could not be inspected.
func CheckRawResult(ds []Detector, server, tool string, raw json.RawMessage) ([]Finding, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, fmt.Errorf("detect: tool result: %w", err)
	}
	if fields == nil {
		return nil, errors.New("detect: tool result is not an object")
	}
	var r mcp.CallToolResult
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("detect: tool result: %w", err)
	}
	for _, known := range []string{"content", "structuredContent", "isError"} {
		delete(fields, known)
	}
	return checkOutput(ds, server, tool, func(w *walker) {
		w.walkResult(r)
		w.walkRawMap("", fields, 1)
	}), nil
}

// CheckError is CheckResult for a JSON-RPC error response, whose message and
// data the model may read too.
func CheckError(ds []Detector, server, tool, message string, data json.RawMessage) []Finding {
	return checkOutput(ds, server, tool, func(w *walker) {
		w.emit("error.message", message)
		var v any
		if len(data) > 0 && json.Unmarshal(data, &v) == nil {
			w.walkAny("error.data", v, 1)
		}
	})
}

func checkOutput(ds []Detector, server, tool string, walk func(*walker)) []Finding {
	var out []Finding
	w := &walker{keys: true, fn: func(field, text string) {
		for _, d := range ds {
			out = append(out, d.CheckText(server, tool, field, text)...)
		}
	}}
	walk(w)
	if w.stoppedReason == "" {
		return out
	}
	for _, d := range ds {
		if d.ID() == idOversize {
			return append(out, oversizeFinding(server, tool, w.stoppedField, w.stoppedReason))
		}
	}
	return out
}

// WalkResult visits every inspectable string of a tool output with its field
// path: the text and other fields of each content item, and structuredContent.
func WalkResult(r mcp.CallToolResult, fn func(field, text string)) {
	w := &walker{keys: true, fn: fn}
	w.walkResult(r)
}

func (w *walker) walkResult(r mcp.CallToolResult) {
	for i, c := range r.Content {
		w.walkContent(fmt.Sprintf("content[%d]", i), c)
	}
	var v any
	if len(r.StructuredContent) > 0 && json.Unmarshal(r.StructuredContent, &v) == nil {
		w.walkAny("structuredContent", v, 1)
	}
}

func (w *walker) walkContent(prefix string, c mcp.Content) {
	w.emit(prefix+".text", c.Text) // whatever the type says
	w.walkContentExtra(prefix, c)
}

func (w *walker) walkContentExtra(prefix string, c mcp.Content) {
	for _, k := range sortedRawKeys(c.Extra) {
		var v any
		if json.Unmarshal(c.Extra[k], &v) != nil {
			continue
		}
		path := joinPath(prefix, k)
		w.emitKey(prefix, k)
		if k == "data" && (c.Type == "image" || c.Type == "audio") {
			w.walkBinary(path, v)
			continue
		}
		obj, ok := v.(map[string]any)
		if k != "resource" || !ok {
			w.walkAny(path, v, 2)
			continue
		}
		if blob, ok := obj["blob"]; ok {
			w.walkBinary(joinPath(path, "blob"), blob)
			delete(obj, "blob")
		}
		w.walkAny(path, obj, 2)
	}
}

// walkBinary handles a field that should hold base64. Real binary data is
// skipped: it is not text, and random bytes would trip rules. What is not
// base64, or decodes to text, is scanned, or the field would be a place to hide
// instructions.
func (w *walker) walkBinary(path string, v any) {
	s, ok := v.(string)
	if !ok {
		w.walkAny(path, v, 3)
		return
	}
	b, err := base64.StdEncoding.DecodeString(s)
	switch {
	case err != nil:
		w.emit(path, s)
	case utf8.Valid(b):
		w.emit(path, string(b))
	}
}

// emitKey visits an object key that does not look like a plain name. Plain
// names are left out so that they do not use up the walk limit.
func (w *walker) emitKey(prefix, k string) {
	if w.keys && !plainKey(k) {
		w.emit(joinPath(prefix, "(key)"), k)
	}
}

func plainKey(k string) bool {
	if len(k) > 64 {
		return false
	}
	for _, r := range k {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_', r == '-', r == '.', r == '$', r == '@', r == ':', r == '/':
		default:
			return false
		}
	}
	return true
}

// TaintsSession reports whether a finding of rule in an output marks the
// session as untrusted. AFW-D012 is included so an output too big to inspect
// fully does not count as clean. AFW-D010 is not: it flags too many normal
// outputs (ARCHITECTURE section 12).
func TaintsSession(rule string) bool {
	switch rule {
	case "AFW-D001", "AFW-D002", "AFW-D004", "AFW-D012":
		return true
	}
	return false
}
