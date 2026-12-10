// Package mcp holds the MCP message shapes the firewall reads and writes.
package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
)

// ToolAnnotations are the optional behaviour hints of a tool. They are
// pointers so that an absent hint stays absent when re-encoded. Hints from a
// server are claims, never facts.
type ToolAnnotations struct {
	Title           string
	ReadOnlyHint    *bool
	DestructiveHint *bool
	IdempotentHint  *bool
	OpenWorldHint   *bool
	// Extra holds annotation keys this struct does not know.
	Extra map[string]json.RawMessage
}

// Tool is one tool definition as a server sent it. Keys the struct does not
// know (including _meta) stay in Extra and are written back, so pinning and
// forwarding never lose data a scanner has not learned about yet.
type Tool struct {
	Name         string
	Title        string
	Description  string
	InputSchema  json.RawMessage
	OutputSchema json.RawMessage
	Annotations  *ToolAnnotations
	// Extra holds every key not listed above.
	Extra map[string]json.RawMessage
}

// Content is one item of a tool result. Fields other than type and text
// (image data, resource links, _meta) stay in Extra.
type Content struct {
	Type  string
	Text  string
	Extra map[string]json.RawMessage
}

// CallToolParams are the params of tools/call.
type CallToolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// CallToolResult is the result of tools/call.
type CallToolResult struct {
	Content           []Content       `json:"content"`
	StructuredContent json.RawMessage `json:"structuredContent,omitempty"`
	IsError           bool            `json:"isError,omitempty"`
}

// ServerInfo names an MCP server implementation.
type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// InitializeResult is the result of initialize.
type InitializeResult struct {
	ProtocolVersion string          `json:"protocolVersion"`
	Capabilities    json.RawMessage `json:"capabilities,omitempty"`
	ServerInfo      ServerInfo      `json:"serverInfo"`
	Instructions    string          `json:"instructions,omitempty"`
}

// ListToolsResult is one page of tools/list.
type ListToolsResult struct {
	Tools      []Tool `json:"tools"`
	NextCursor string `json:"nextCursor,omitempty"`
}

// field binds a JSON key to a pointer to decode into.
type field struct {
	key string
	ptr any
}

// decodeObject decodes the JSON object b. Keys listed in fields go to their
// pointers, the rest are returned as extra (nil when there are none).
func decodeObject(b []byte, fields []field) (map[string]json.RawMessage, error) {
	var all map[string]json.RawMessage
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, err
	}
	if all == nil {
		return nil, fmt.Errorf("mcp: expected an object, got null")
	}
	for _, f := range fields {
		raw, ok := all[f.key]
		if !ok {
			continue
		}
		delete(all, f.key)
		if p, isRaw := f.ptr.(*json.RawMessage); isRaw {
			*p = append(json.RawMessage(nil), raw...)
			continue
		}
		if err := json.Unmarshal(raw, f.ptr); err != nil {
			return nil, fmt.Errorf("mcp: field %q: %w", f.key, err)
		}
	}
	if len(all) == 0 {
		return nil, nil
	}
	return all, nil
}

// kv is one output key with its encoded value.
type kv struct {
	key string
	val []byte
}

// encodeObject writes the known pairs in order, then extra in sorted key
// order so the output is deterministic.
func encodeObject(pairs []kv, extra map[string]json.RawMessage) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	n := 0
	put := func(k string, v []byte) error {
		kb, err := json.Marshal(k)
		if err != nil {
			return err
		}
		if n > 0 {
			buf.WriteByte(',')
		}
		n++
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(v)
		return nil
	}
	for _, p := range pairs {
		if err := put(p.key, p.val); err != nil {
			return nil, err
		}
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := extra[k]
		if len(v) == 0 {
			v = json.RawMessage("null")
		}
		if err := put(k, v); err != nil {
			return nil, err
		}
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// str appends a string pair unless s is empty.
func str(pairs []kv, key, s string) []kv {
	if s == "" {
		return pairs
	}
	b, _ := json.Marshal(s)
	return append(pairs, kv{key, b})
}

// raw appends a raw pair unless r is empty.
func raw(pairs []kv, key string, r json.RawMessage) []kv {
	if len(r) == 0 {
		return pairs
	}
	return append(pairs, kv{key, r})
}

// UnmarshalJSON decodes a tool and keeps unknown keys in Extra.
func (t *Tool) UnmarshalJSON(b []byte) error {
	var out Tool
	extra, err := decodeObject(b, []field{
		{"name", &out.Name}, {"title", &out.Title}, {"description", &out.Description},
		{"inputSchema", &out.InputSchema}, {"outputSchema", &out.OutputSchema},
		{"annotations", &out.Annotations},
	})
	if err != nil {
		return fmt.Errorf("mcp: tool: %w", err)
	}
	out.Extra = extra
	*t = out
	return nil
}

// MarshalJSON writes the known fields, then Extra.
func (t Tool) MarshalJSON() ([]byte, error) {
	name, _ := json.Marshal(t.Name)
	pairs := []kv{{"name", name}}
	pairs = str(pairs, "title", t.Title)
	pairs = str(pairs, "description", t.Description)
	pairs = raw(pairs, "inputSchema", t.InputSchema)
	pairs = raw(pairs, "outputSchema", t.OutputSchema)
	if t.Annotations != nil {
		a, err := json.Marshal(t.Annotations)
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, kv{"annotations", a})
	}
	return encodeObject(pairs, t.Extra)
}

// UnmarshalJSON decodes annotations and keeps unknown keys in Extra.
func (a *ToolAnnotations) UnmarshalJSON(b []byte) error {
	var out ToolAnnotations
	extra, err := decodeObject(b, []field{
		{"title", &out.Title}, {"readOnlyHint", &out.ReadOnlyHint},
		{"destructiveHint", &out.DestructiveHint}, {"idempotentHint", &out.IdempotentHint},
		{"openWorldHint", &out.OpenWorldHint},
	})
	if err != nil {
		return fmt.Errorf("mcp: annotations: %w", err)
	}
	out.Extra = extra
	*a = out
	return nil
}

// MarshalJSON writes the hints that are set, then Extra.
func (a ToolAnnotations) MarshalJSON() ([]byte, error) {
	var pairs []kv
	pairs = str(pairs, "title", a.Title)
	for _, h := range []struct {
		key string
		v   *bool
	}{
		{"readOnlyHint", a.ReadOnlyHint}, {"destructiveHint", a.DestructiveHint},
		{"idempotentHint", a.IdempotentHint}, {"openWorldHint", a.OpenWorldHint},
	} {
		if h.v != nil {
			b, _ := json.Marshal(*h.v)
			pairs = append(pairs, kv{h.key, b})
		}
	}
	return encodeObject(pairs, a.Extra)
}

// UnmarshalJSON decodes a content item and keeps unknown keys in Extra.
func (c *Content) UnmarshalJSON(b []byte) error {
	var out Content
	extra, err := decodeObject(b, []field{{"type", &out.Type}, {"text", &out.Text}})
	if err != nil {
		return fmt.Errorf("mcp: content: %w", err)
	}
	out.Extra = extra
	*c = out
	return nil
}

// MarshalJSON writes type, text, then Extra.
func (c Content) MarshalJSON() ([]byte, error) {
	t, _ := json.Marshal(c.Type)
	pairs := []kv{{"type", t}}
	pairs = str(pairs, "text", c.Text)
	return encodeObject(pairs, c.Extra)
}
