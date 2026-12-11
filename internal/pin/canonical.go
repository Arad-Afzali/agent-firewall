// Package pin hashes tool definitions and keeps the lock file (ARCHITECTURE §6).
package pin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// Hash returns "sha256:<hex>" of the canonical form of t: the JSON object
// {name, title, description, inputSchema, outputSchema, annotations} with
// absent fields left out, every value decoded into any (numbers kept as their
// exact text) and re-marshalled, which sorts object keys and drops whitespace.
//
// Tool-level keys outside that list (Extra) are not pinned, so a server that
// starts sending a new spec field raises no alarm. Annotations are pinned
// whole, including keys this build does not know: they are claims about what
// the tool does, so a change there is worth a look.
//
// Numbers are compared as written: 1 and 1.0 hash differently, because a
// server that rewrites a schema number has changed the schema. An empty string
// and an absent title or description hash the same.
func Hash(t mcp.Tool) (string, error) {
	obj := map[string]any{"name": t.Name}
	if t.Title != "" {
		obj["title"] = t.Title
	}
	if t.Description != "" {
		obj["description"] = t.Description
	}
	for _, f := range []struct {
		key string
		raw json.RawMessage
	}{{"inputSchema", t.InputSchema}, {"outputSchema", t.OutputSchema}} {
		if len(f.raw) == 0 {
			continue
		}
		v, err := decodeExact(f.raw)
		if err != nil {
			return "", fmt.Errorf("pin: tool %s: %s: %w", Sanitize(t.Name, 80), f.key, err)
		}
		obj[f.key] = v
	}
	if t.Annotations != nil {
		b, err := json.Marshal(t.Annotations)
		if err != nil {
			return "", fmt.Errorf("pin: tool %s: annotations: %w", Sanitize(t.Name, 80), err)
		}
		v, err := decodeExact(b)
		if err != nil {
			return "", fmt.Errorf("pin: tool %s: annotations: %w", Sanitize(t.Name, 80), err)
		}
		obj["annotations"] = v
	}
	canon, err := json.Marshal(obj)
	if err != nil {
		return "", fmt.Errorf("pin: canonical form: %w", err)
	}
	sum := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// decodeExact decodes one JSON value, keeping numbers as json.Number, and
// rejects anything after it.
func decodeExact(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("data after the JSON value")
	}
	return v, nil
}

// Sanitize makes text from a server or a config safe to print or log: every
// rune that is not printable becomes '?' and the result is cut to max runes.
func Sanitize(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == max {
			b.WriteString("...")
			break
		}
		if !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
