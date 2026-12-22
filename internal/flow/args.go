package flow

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

const maxArgsDepth = 512

var errBadArgs = errors.New("flow: arguments must be a single JSON object")

// keyKind classifies an argument's nearest object key so each checker knows
// how to interpret string values underneath it.
type keyKind int

const (
	kindOther keyKind = iota
	kindPath
	kindURL
	kindText
)

// argString is one string found while walking tool arguments (either a value
// or an object key itself).
type argString struct {
	value string
	kind  keyKind
}

var (
	textKeyWords = words("content contents text body message description title " +
		"query pattern code script comment prompt note string")
	pathKeyWords = words("path paths file files filename filepath dir directory " +
		"folder root cwd source destination")
	urlKeyWords = words("url urls uri uris href link endpoint host hostname " +
		"domain webhook")
)

// classifyKey derives a key's kind from its identifier words. A key whose last
// word is a text word counts as text (e.g. file_content, oldText); otherwise
// path beats URL and URL beats text.
func classifyKey(key string) keyKind {
	ws := splitWords(key)
	if len(ws) == 0 {
		return kindOther
	}
	if textKeyWords[ws[len(ws)-1]] {
		return kindText
	}
	hasPath, hasURL, hasText := false, false, false
	for _, w := range ws {
		if pathKeyWords[w] {
			hasPath = true
		}
		if urlKeyWords[w] {
			hasURL = true
		}
		if textKeyWords[w] {
			hasText = true
		}
	}
	switch {
	case hasPath:
		return kindPath
	case hasURL:
		return kindURL
	case hasText:
		return kindText
	default:
		return kindOther
	}
}

// walkArgs decodes raw as a single JSON object using UseNumber and returns
// every string value and object key at any depth. Empty input and JSON null
// are treated as empty arguments.
func walkArgs(raw json.RawMessage) ([]argString, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}

	// Token streaming visits every occurrence of duplicate object keys rather
	// than letting a later key overwrite an earlier one in a map.
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return nil, errBadArgs
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errBadArgs
	}

	var out []argString
	if err := walkObject(dec, kindOther, 1, &out); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errBadArgs
	}
	return out, nil
}

func walkObject(dec *json.Decoder, parentKind keyKind, depth int, out *[]argString) error {
	if depth > maxArgsDepth {
		return errBadArgs
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return errBadArgs
		}
		key, ok := tok.(string)
		if !ok {
			return errBadArgs
		}
		// Keys themselves are inspected as generic strings so hidden paths,
		// URLs or secrets in keys are caught without flagging normal field names.
		*out = append(*out, argString{value: key, kind: kindOther})

		childKind := classifyKey(key)
		if childKind == kindOther && (parentKind == kindPath || parentKind == kindURL) {
			childKind = parentKind
		}
		if err := walkValue(dec, childKind, depth, out); err != nil {
			return err
		}
	}
	tok, err := dec.Token()
	if err != nil {
		return errBadArgs
	}
	if d, ok := tok.(json.Delim); !ok || d != '}' {
		return errBadArgs
	}
	return nil
}

func walkArray(dec *json.Decoder, kind keyKind, depth int, out *[]argString) error {
	if depth > maxArgsDepth {
		return errBadArgs
	}
	for dec.More() {
		if err := walkValue(dec, kind, depth, out); err != nil {
			return err
		}
	}
	tok, err := dec.Token()
	if err != nil {
		return errBadArgs
	}
	if d, ok := tok.(json.Delim); !ok || d != ']' {
		return errBadArgs
	}
	return nil
}

func walkValue(dec *json.Decoder, kind keyKind, depth int, out *[]argString) error {
	tok, err := dec.Token()
	if err != nil {
		return errBadArgs
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			return walkObject(dec, kind, depth+1, out)
		case '[':
			return walkArray(dec, kind, depth+1, out)
		default:
			return errBadArgs
		}
	case string:
		*out = append(*out, argString{value: v, kind: kind})
		return nil
	case json.Number, bool, nil:
		return nil
	default:
		return errBadArgs
	}
}
