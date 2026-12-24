package clientcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// jsonSpan is a [Start, End) byte range within a JSON document.
type jsonSpan struct {
	Start int
	End   int
}

// jsonMember is one direct key/value pair inside a JSON object.
type jsonMember struct {
	Key      string
	KeyStart int
	KeyEnd   int
	ValStart int
	ValEnd   int
}

// jsonArray is a JSON array with the byte offsets of its brackets and elements.
type jsonArray struct {
	Open  int
	Close int
	Elems []jsonSpan
}

// byteEdit replaces data[Start:End] with Replace.
type byteEdit struct {
	Start   int
	End     int
	Replace []byte
}

func isJSONWS(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func skipJSONWS(data []byte, pos int) int {
	for pos < len(data) && isJSONWS(data[pos]) {
		pos++
	}
	return pos
}

// scanJSONString reads a JSON string token starting at pos and returns its
// decoded value and the byte offset immediately after the closing quote.
func scanJSONString(data []byte, pos int) (string, int, error) {
	if pos >= len(data) || data[pos] != '"' {
		return "", 0, errors.New("expected JSON string")
	}
	end, err := skipJSONString(data, pos)
	if err != nil {
		return "", 0, err
	}
	var val string
	if err := json.Unmarshal(data[pos:end], &val); err != nil {
		return "", 0, errors.New("invalid JSON string")
	}
	return val, end, nil
}

// skipJSONString advances past a JSON string starting at pos.
func skipJSONString(data []byte, pos int) (int, error) {
	if pos >= len(data) || data[pos] != '"' {
		return 0, errors.New("expected JSON string")
	}
	i := pos + 1
	for i < len(data) {
		switch data[i] {
		case '\\':
			i += 2
		case '"':
			return i + 1, nil
		default:
			i++
		}
	}
	return 0, errors.New("unterminated JSON string")
}

// scanJSONValueEnd returns the byte offset immediately after the JSON value
// starting at pos. It is iterative so arbitrarily deep JSON cannot overflow
// the stack. Precondition: json.Valid(data) is true.
func scanJSONValueEnd(data []byte, pos int) (int, error) {
	if pos >= len(data) {
		return 0, errors.New("unexpected end of JSON")
	}
	switch data[pos] {
	case '"':
		return skipJSONString(data, pos)
	case '{', '[':
		depth := 0
		i := pos
		for i < len(data) {
			switch data[i] {
			case '"':
				next, err := skipJSONString(data, i)
				if err != nil {
					return 0, err
				}
				i = next
			case '{', '[':
				depth++
				i++
			case '}', ']':
				depth--
				i++
				if depth == 0 {
					return i, nil
				}
			default:
				i++
			}
		}
		return 0, errors.New("unterminated JSON container")
	default:
		i := pos
		for i < len(data) {
			b := data[i]
			if isJSONWS(b) || b == ',' || b == '}' || b == ']' {
				break
			}
			i++
		}
		if i == pos {
			return 0, errors.New("expected JSON value")
		}
		return i, nil
	}
}

// parseJSONObject parses the direct members of the JSON object spanning
// data[start:end]. Precondition: json.Valid(data) is true.
func parseJSONObject(data []byte, start, end int) ([]jsonMember, error) {
	if start >= end || end > len(data) || data[start] != '{' {
		return nil, errors.New("expected JSON object")
	}
	pos := skipJSONWS(data, start+1)
	if pos < end && data[pos] == '}' {
		return nil, nil
	}
	var members []jsonMember
	for pos < end {
		keyStart := pos
		key, keyEnd, err := scanJSONString(data, pos)
		if err != nil {
			return nil, err
		}
		pos = skipJSONWS(data, keyEnd)
		if pos >= end || data[pos] != ':' {
			return nil, errors.New("expected ':' in JSON object")
		}
		pos = skipJSONWS(data, pos+1)
		valStart := pos
		valEnd, err := scanJSONValueEnd(data, pos)
		if err != nil {
			return nil, err
		}
		members = append(members, jsonMember{
			Key:      key,
			KeyStart: keyStart,
			KeyEnd:   keyEnd,
			ValStart: valStart,
			ValEnd:   valEnd,
		})
		pos = skipJSONWS(data, valEnd)
		if pos >= end {
			return nil, errors.New("unterminated JSON object")
		}
		if data[pos] == '}' {
			return members, nil
		}
		if data[pos] != ',' {
			return nil, errors.New("expected ',' or '}' in JSON object")
		}
		pos = skipJSONWS(data, pos+1)
	}
	return nil, errors.New("unterminated JSON object")
}

// parseJSONArray parses the direct elements of the JSON array spanning
// data[start:end]. Precondition: json.Valid(data) is true.
func parseJSONArray(data []byte, start, end int) (jsonArray, error) {
	if start >= end || end > len(data) || data[start] != '[' {
		return jsonArray{}, errors.New("expected JSON array")
	}
	arr := jsonArray{Open: start}
	pos := skipJSONWS(data, start+1)
	if pos < end && data[pos] == ']' {
		arr.Close = pos
		return arr, nil
	}
	for pos < end {
		valStart := pos
		valEnd, err := scanJSONValueEnd(data, pos)
		if err != nil {
			return jsonArray{}, err
		}
		arr.Elems = append(arr.Elems, jsonSpan{Start: valStart, End: valEnd})
		pos = skipJSONWS(data, valEnd)
		if pos >= end {
			return jsonArray{}, errors.New("unterminated JSON array")
		}
		if data[pos] == ']' {
			arr.Close = pos
			return arr, nil
		}
		if data[pos] != ',' {
			return jsonArray{}, errors.New("expected ',' or ']' in JSON array")
		}
		pos = skipJSONWS(data, pos+1)
	}
	return jsonArray{}, errors.New("unterminated JSON array")
}

// encodeJSONString encodes s as a JSON string without escaping '<', '>' or '&'.
func encodeJSONString(s string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, fmt.Errorf("encode string: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// applyByteEdits applies non-overlapping byte replacements to data in one pass.
func applyByteEdits(data []byte, edits []byteEdit) ([]byte, error) {
	if len(edits) == 0 {
		return data, nil
	}
	sorted := make([]byteEdit, len(edits))
	copy(sorted, edits)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Start != sorted[j].Start {
			return sorted[i].Start < sorted[j].Start
		}
		return sorted[i].End < sorted[j].End
	})
	var buf bytes.Buffer
	buf.Grow(len(data) + len(sorted)*64)
	cursor := 0
	for _, e := range sorted {
		if e.Start < cursor || e.End < e.Start || e.End > len(data) {
			return nil, errors.New("overlapping or out-of-bounds edit")
		}
		buf.Write(data[cursor:e.Start])
		buf.Write(e.Replace)
		cursor = e.End
	}
	buf.Write(data[cursor:])
	return buf.Bytes(), nil
}
