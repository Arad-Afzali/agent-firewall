package jsonrpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// maxDepth bounds nesting in checkKeys. encoding/json already stops at
// 10000; this keeps the recursion well inside the goroutine stack.
const maxDepth = 1000

// checkKeys rejects any object, at any depth, holding two keys that
// encoding/json would treat as the same field. Go matches keys without
// regard to case (and folds some non-ASCII letters, such as the long s
// "ſ" to "s"), and the last match wins, while servers in other languages
// usually match exactly and may keep the first. So
// {"method":"tools/call","METHOD":"ping"} would read as ping here and as
// tools/call in the server: a way past every check.
func checkKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return checkValue(dec, 0)
}

func checkValue(dec *json.Decoder, depth int) error {
	if depth > maxDepth {
		return errors.New("nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]string)
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := kt.(string)
			f := foldKey(key)
			if prev, dup := seen[f]; dup {
				return fmt.Errorf("keys %q and %q collide", prev, key)
			}
			seen[f] = key
			if err := checkValue(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := checkValue(dec, depth+1); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token() // closing delimiter
	return err
}

// foldKey maps a key the way encoding/json compares field names, so two
// keys Go would confuse fold to the same string.
func foldKey(s string) string {
	return strings.Map(func(r rune) rune {
		return unicode.ToUpper(unicode.ToLower(r))
	}, s)
}
