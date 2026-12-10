package jsonrpc

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

// DefaultMaxLine is the longest line a Reader accepts when none is set.
const DefaultMaxLine = 32 << 20

// ErrLineTooLong is returned for a line longer than the reader's limit. The
// line is skipped; the next call to Next continues after it.
var ErrLineTooLong = errors.New("jsonrpc: line too long")

// Reader reads newline-delimited JSON-RPC messages.
type Reader struct {
	br      *bufio.Reader
	maxLine int
}

// NewReader returns a Reader over r. A line (not counting its line ending)
// longer than maxLine bytes is rejected; maxLine <= 0 means DefaultMaxLine.
func NewReader(r io.Reader, maxLine int) *Reader {
	if maxLine <= 0 {
		maxLine = DefaultMaxLine
	}
	return &Reader{br: bufio.NewReaderSize(r, 64<<10), maxLine: maxLine}
}

// Next returns the next non-empty line and the messages parsed from it (one,
// or several for a batch). line is the exact bytes received, minus the
// trailing "\n" or "\r\n", and is owned by the caller.
//
// If the line is not valid JSON-RPC, Next returns the line with an error
// satisfying errors.Is(err, ErrInvalid), so the caller can forward or drop
// it. A line over the limit gives a nil line and ErrLineTooLong; its bytes
// are discarded as they arrive, never held in memory. At the end of input
// Next returns io.EOF; a last line with no newline is still returned.
// Other errors come from the underlying reader.
func (r *Reader) Next() (line []byte, msgs []*Message, err error) {
	for {
		line, err = r.readLine()
		if err != nil {
			return line, nil, err
		}
		if len(line) == 0 {
			continue
		}
		msgs, err = decodeLine(line)
		if err != nil {
			return line, nil, err
		}
		return line, msgs, nil
	}
}

// readLine returns one line without its ending. Empty lines come back empty;
// the caller skips them.
func (r *Reader) readLine() ([]byte, error) {
	var buf []byte
	tooLong := false
	for {
		chunk, err := r.br.ReadSlice('\n')
		if !tooLong {
			if len(buf)+len(chunk) > r.maxLine+2 { // +2: room for "\r\n"
				tooLong = true
				buf = nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		switch {
		case err == nil:
			// Got the newline.
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if len(buf) == 0 && !tooLong {
				return nil, io.EOF
			}
		default:
			return nil, fmt.Errorf("jsonrpc: read: %w", err)
		}
		if tooLong {
			return nil, ErrLineTooLong
		}
		buf = bytes.TrimSuffix(buf, []byte("\n"))
		buf = bytes.TrimSuffix(buf, []byte("\r"))
		if len(buf) > r.maxLine {
			return nil, ErrLineTooLong
		}
		return buf, nil
	}
}
