package jsonrpc

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

type result struct {
	line  string
	kinds []Kind
	err   error // compared with errors.Is
}

func readAll(t *testing.T, in string, max int) []result {
	t.Helper()
	r := NewReader(strings.NewReader(in), max)
	var out []result
	for i := 0; i < 1000; i++ {
		line, msgs, err := r.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		res := result{line: string(line), err: err}
		for _, m := range msgs {
			res.kinds = append(res.kinds, m.Kind())
		}
		out = append(out, res)
	}
	t.Fatal("reader did not reach EOF")
	return nil
}

func TestReaderNext(t *testing.T) {
	req := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	note := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	resp := `{"jsonrpc":"2.0","id":"7","result":{"tools":[]}}`
	errResp := `{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"no"}}`
	batch := `[` + req + `,` + note + `]`
	spaced := `  {"jsonrpc": "2.0", "id": 1, "method": "x"}  `

	tests := []struct {
		name string
		in   string
		want []result
	}{
		{"request", req + "\n", []result{{req, []Kind{Request}, nil}}},
		{"notification", note + "\n", []result{{note, []Kind{Notification}, nil}}},
		{"response", resp + "\n", []result{{resp, []Kind{Response}, nil}}},
		{"error response", errResp + "\n", []result{{errResp, []Kind{Response}, nil}}},
		{"batch", batch + "\n", []result{{batch, []Kind{Request, Notification}, nil}}},
		{"raw bytes kept", spaced + "\n", []result{{spaced, []Kind{Request}, nil}}},
		{"crlf", req + "\r\n" + note + "\r\n", []result{
			{req, []Kind{Request}, nil}, {note, []Kind{Notification}, nil}}},
		{"empty lines skipped", "\n\r\n" + req + "\n\n", []result{{req, []Kind{Request}, nil}}},
		{"no trailing newline", req, []result{{req, []Kind{Request}, nil}}},
		{"empty input", "", nil},
		{"invalid json", "not json\n" + req + "\n", []result{
			{"not json", nil, ErrInvalid}, {req, []Kind{Request}, nil}}},
		{"truncated json", `{"jsonrpc":"2.0",` + "\n", []result{{`{"jsonrpc":"2.0",`, nil, ErrInvalid}}},
		{"json but not rpc", `{"hello":1}` + "\n", []result{{`{"hello":1}`, nil, ErrInvalid}}},
		{"scalar", "42\n", []result{{"42", nil, ErrInvalid}}},
		{"null id", `{"jsonrpc":"2.0","id":null,"method":"m"}` + "\n", []result{
			{`{"jsonrpc":"2.0","id":null,"method":"m"}`, nil, ErrInvalid}}},
		{"empty batch", "[]\n", []result{{"[]", nil, ErrInvalid}}},
		{"batch with bad element", `[` + req + `,{}]` + "\n", []result{
			{`[` + req + `,{}]`, nil, ErrInvalid}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := readAll(t, tt.in, 0)
			if len(got) != len(tt.want) {
				t.Fatalf("got %d results %+v, want %d", len(got), got, len(tt.want))
			}
			for i, w := range tt.want {
				g := got[i]
				if g.line != w.line {
					t.Errorf("[%d] line = %q, want %q", i, g.line, w.line)
				}
				if !errors.Is(g.err, w.err) || (w.err == nil) != (g.err == nil) {
					t.Errorf("[%d] err = %v, want %v", i, g.err, w.err)
				}
				if len(g.kinds) != len(w.kinds) {
					t.Errorf("[%d] kinds = %v, want %v", i, g.kinds, w.kinds)
					continue
				}
				for j := range w.kinds {
					if g.kinds[j] != w.kinds[j] {
						t.Errorf("[%d] kinds = %v, want %v", i, g.kinds, w.kinds)
					}
				}
			}
		})
	}
}

func TestReaderLongLine(t *testing.T) {
	ok := `{"jsonrpc":"2.0","method":"n"}`
	tests := []struct {
		name string
		size int // bytes in the long line
		max  int
		term string
	}{
		{"just over limit", 101, 100, "\n"},
		{"far over limit", 1 << 20, 100, "\n"},
		{"40 MiB over default", 40 << 20, 0, "\n"},
		{"long line with crlf", 500, 100, "\r\n"},
		{"long line at EOF", 500, 100, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			long := bytes.Repeat([]byte("a"), tt.size)
			in := string(long) + tt.term
			if tt.term != "" {
				in += ok + "\n"
			}
			got := readAll(t, in, tt.max)
			if len(got) == 0 || !errors.Is(got[0].err, ErrLineTooLong) {
				t.Fatalf("first result = %+v, want ErrLineTooLong", got)
			}
			if got[0].line != "" {
				t.Errorf("too-long line returned %d bytes, want none", len(got[0].line))
			}
			if tt.term != "" {
				if len(got) != 2 || got[1].err != nil || got[1].line != ok {
					t.Errorf("reader did not resync: %+v", got[1:])
				}
			}
		})
	}
}

func TestReaderLimitBoundary(t *testing.T) {
	line := `{"jsonrpc":"2.0","method":"n"}`
	for _, term := range []string{"\n", "\r\n"} {
		if got := readAll(t, line+term, len(line)); len(got) != 1 || got[0].err != nil {
			t.Errorf("line at limit with %q: %+v", term, got)
		}
		if got := readAll(t, line+term, len(line)-1); len(got) != 1 || !errors.Is(got[0].err, ErrLineTooLong) {
			t.Errorf("line over limit with %q: %+v", term, got)
		}
	}
}

func TestReaderLineIsOwned(t *testing.T) {
	a := `{"jsonrpc":"2.0","method":"a"}`
	b := `{"jsonrpc":"2.0","method":"b"}`
	r := NewReader(strings.NewReader(a+"\n"+b+"\n"), 0)
	l1, _, _ := r.Next()
	_, _, _ = r.Next()
	if string(l1) != a {
		t.Errorf("first line changed after second read: %q", l1)
	}
}

func FuzzReader(f *testing.F) {
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n",
		`[{"jsonrpc":"2.0","method":"n"}]` + "\r\n",
		"\n\n", "{", `{"jsonrpc":"2.0","id":null,"method":"m"}`, "[]", "\x00\xff\n",
		strings.Repeat("a", 300) + "\n{}\n",
	} {
		f.Add([]byte(s))
	}
	const max = 256
	f.Fuzz(func(t *testing.T, data []byte) {
		r := NewReader(bytes.NewReader(data), max)
		total := 0
		for {
			line, msgs, err := r.Next()
			if errors.Is(err, io.EOF) {
				return
			}
			switch {
			case err == nil:
				if len(line) == 0 || len(msgs) == 0 {
					t.Fatalf("success with empty line or messages: %q", line)
				}
				for _, m := range msgs {
					if m.Kind() == Invalid {
						t.Fatalf("invalid message accepted: %q", line)
					}
				}
			case errors.Is(err, ErrInvalid):
				if len(line) == 0 || msgs != nil {
					t.Fatalf("bad ErrInvalid result: %q %v", line, msgs)
				}
			case errors.Is(err, ErrLineTooLong):
				if line != nil {
					t.Fatal("too-long line returned bytes")
				}
			default:
				t.Fatalf("unexpected error: %v", err)
			}
			if len(line) > max || bytes.ContainsAny(line, "\n") {
				t.Fatalf("bad line: len %d", len(line))
			}
			total += len(line) + 1
			if total > len(data)+len(data)+1 {
				t.Fatal("reader produced more than it was given")
			}
		}
	})
}
