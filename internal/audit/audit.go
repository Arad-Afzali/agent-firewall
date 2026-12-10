// Package audit writes the append-only JSON Lines audit log (ARCHITECTURE §11).
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Arad-Afzali/agent-firewall/internal/paths"
)

// Caps on free-text fields, in bytes. They keep a line well under 4 KiB so a
// single O_APPEND write is not interleaved with another process's.
const (
	MaxEvidence = 200
	MaxDetail   = 1000
	MaxName     = 128 // session, server, event, tool, rule: names can come from a hostile server
	maxLine     = 4096
)

// ErrClosed is returned by Log after Close.
var ErrClosed = errors.New("audit: logger closed")

// Event is one audit record.
//
// It deliberately has no field that can carry raw tool arguments or outputs
// (invariant 4, "no secrets at rest"): arguments appear only as ArgsSHA256
// from HashArgs. Do not add one; put a short, non-secret description in
// Detail instead.
type Event struct {
	Time       time.Time // zero means "now"
	Session    string
	Server     string
	Event      string
	Tool       string
	Rule       string
	ArgsSHA256 string
	Evidence   string // capped at MaxEvidence bytes
	Detail     string // capped at MaxDetail bytes
}

// wire fixes the field order of a line and omits empty fields.
type wire struct {
	Time       string `json:"time"`
	Session    string `json:"session,omitempty"`
	Server     string `json:"server,omitempty"`
	Event      string `json:"event,omitempty"`
	Tool       string `json:"tool,omitempty"`
	Rule       string `json:"rule,omitempty"`
	ArgsSHA256 string `json:"args_sha256,omitempty"`
	Evidence   string `json:"evidence,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// Logger appends events to a file. It is safe for concurrent use.
type Logger struct {
	mu     sync.Mutex
	f      *os.File // nil for Discard
	closed bool
}

// Discard drops every event. Its Close does nothing.
var Discard = &Logger{}

// Open opens (creating if needed) the log at path, mode 0600, append-only.
func Open(path string) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open %s: %w", path, err)
	}
	return &Logger{f: f}, nil
}

// OpenDefault opens audit.jsonl in the state directory.
func OpenDefault() (*Logger, error) {
	dir, err := paths.StateDir()
	if err != nil {
		return nil, fmt.Errorf("audit: state dir: %w", err)
	}
	return Open(filepath.Join(dir, "audit.jsonl"))
}

// Log writes one event as one line. A write error is returned and leaves the
// logger usable. It never panics.
func (l *Logger) Log(e Event) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("audit: log: %v", r)
		}
	}()
	if l == nil || l.f == nil {
		return nil
	}
	line, err := encode(e)
	if err != nil {
		return fmt.Errorf("audit: encode: %w", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ErrClosed
	}
	if _, err := l.f.Write(line); err != nil {
		return fmt.Errorf("audit: write: %w", err)
	}
	return nil
}

// Close closes the file. Later Log calls return ErrClosed.
func (l *Logger) Close() error {
	if l == nil || l.f == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	return l.f.Close()
}

func encode(e Event) ([]byte, error) {
	t := e.Time
	if t.IsZero() {
		t = time.Now()
	}
	w := wire{
		Time:       t.UTC().Format("2006-01-02T15:04:05.000Z07:00"),
		Session:    truncate(e.Session, MaxName),
		Server:     truncate(e.Server, MaxName),
		Event:      truncate(e.Event, MaxName),
		Tool:       truncate(e.Tool, MaxName),
		Rule:       truncate(e.Rule, MaxName),
		ArgsSHA256: truncate(e.ArgsSHA256, MaxName),
		Evidence:   truncate(e.Evidence, MaxEvidence),
		Detail:     truncate(e.Detail, MaxDetail),
	}
	// JSON escaping can make text up to six times longer (\u0000), so the
	// byte caps alone do not keep a line under 4 KiB. Shrink the free text
	// until it fits: one O_APPEND write is only safe from interleaving
	// when it is small.
	for {
		b, err := json.Marshal(w)
		if err != nil {
			return nil, err
		}
		if len(b) < maxLine || (w.Detail == "" && w.Evidence == "") {
			return append(b, '\n'), nil
		}
		w.Detail = truncate(w.Detail, len(w.Detail)/2)
		w.Evidence = truncate(w.Evidence, len(w.Evidence)/2)
	}
}

// truncate cuts s to at most max bytes without splitting a UTF-8 rune.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	n := max
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// HashArgs returns "sha256:<hex>" of the canonical form of args: decoded with
// numbers kept exact and re-encoded with sorted object keys and no
// whitespace. Invalid JSON is hashed as the raw bytes. It never fails.
func HashArgs(args json.RawMessage) string {
	data := []byte(args)
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err == nil && !dec.More() {
		if canon, err := json.Marshal(v); err == nil {
			data = canon
		}
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}
