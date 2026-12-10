package jsonrpc

import (
	"fmt"
	"io"
	"sync"
)

// Writer writes newline-delimited messages. It is safe for concurrent use,
// and each line goes out in a single Write call, so lines never interleave.
type Writer struct {
	mu sync.Mutex
	w  io.Writer
}

// NewWriter returns a Writer that writes to w.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// WriteLine writes b followed by "\n". b must not contain a newline, or it
// would be read as two messages; that is rejected.
func (w *Writer) WriteLine(b []byte) error {
	for _, c := range b {
		if c == '\n' {
			return fmt.Errorf("jsonrpc: write: line contains a newline")
		}
	}
	out := make([]byte, 0, len(b)+1)
	out = append(out, b...)
	out = append(out, '\n')
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := w.w.Write(out); err != nil {
		return fmt.Errorf("jsonrpc: write: %w", err)
	}
	return nil
}
