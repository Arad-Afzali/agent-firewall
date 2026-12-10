package jsonrpc

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

// callCounter records each Write call separately.
type callCounter struct {
	mu    sync.Mutex
	calls [][]byte
}

func (c *callCounter) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, append([]byte(nil), p...))
	return len(p), nil
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("boom") }

func TestWriterWriteLine(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{"plain", `{"a":1}`, "{\"a\":1}\n", false},
		{"empty", ``, "\n", false},
		{"embedded newline", "a\nb", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			err := NewWriter(&buf).WriteLine([]byte(tt.in))
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if buf.String() != tt.want {
				t.Errorf("wrote %q, want %q", buf.String(), tt.want)
			}
		})
	}
}

func TestWriterError(t *testing.T) {
	if err := NewWriter(failWriter{}).WriteLine([]byte("x")); err == nil {
		t.Error("want error from failing writer")
	}
}

func TestWriterConcurrent(t *testing.T) {
	var c callCounter
	w := NewWriter(&c)
	const n = 50
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := w.WriteLine([]byte(strings.Repeat(fmt.Sprint(i%10), 100))); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if len(c.calls) != n {
		t.Fatalf("got %d Write calls, want %d (one per line)", len(c.calls), n)
	}
	for _, call := range c.calls {
		if len(call) != 101 || call[100] != '\n' || strings.Count(string(call), string(call[0])) != 100 {
			t.Fatalf("malformed call %q", call)
		}
	}
}
