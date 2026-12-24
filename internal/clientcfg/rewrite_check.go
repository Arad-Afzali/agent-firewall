package clientcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
)

func checkWrapResult(orig, out []byte, includeProjects bool, wrapped []RecordedEntry) error {
	if !json.Valid(out) {
		return errors.New("internal self-check failed: output is not valid JSON")
	}
	rt, _, err := unwrapCore(out, includeProjects, wrapped, false)
	if err != nil {
		return fmt.Errorf("internal self-check failed: unwrap: %w", err)
	}
	if !bytes.Equal(rt.Data, orig) {
		return errors.New("internal self-check failed: unwrap did not restore original bytes")
	}
	return checkSameData(out, orig, wrapped)
}

func checkUnwrapResult(orig, out []byte, unwrapped []RecordedEntry) error {
	if !json.Valid(out) {
		return errors.New("internal self-check failed: output is not valid JSON")
	}
	return checkSameData(orig, out, unwrapped)
}

// checkSameData reports an error unless plain equals wrapped with the changed
// entries reduced to the command that afw proxy would start.
func checkSameData(wrapped, plain []byte, changed []RecordedEntry) error {
	vw, err1 := decodeUseNumber(wrapped)
	vp, err2 := decodeUseNumber(plain)
	if err1 != nil || err2 != nil {
		return errors.New("internal self-check failed: decode")
	}
	for _, ch := range changed {
		w, p := entryAt(vw, ch), entryAt(vp, ch)
		if w == nil || p == nil {
			return errors.New("internal self-check failed: entry is gone")
		}
		cmd, _ := w["command"].(string)
		args, _ := w["args"].([]any)
		strs := make([]string, len(args))
		for i, a := range args {
			strs[i], _ = a.(string)
		}
		idx, ok := proxyCommandIndex(cmd, strs)
		if !ok {
			return errors.New("internal self-check failed: entry is not behind afw")
		}
		w["command"], w["args"] = args[idx], args[idx+1:]
		if _, ok := p["args"]; !ok {
			p["args"] = []any{} // the same to a client as no args
		}
	}
	if !reflect.DeepEqual(vw, vp) {
		return errors.New("internal self-check failed: unexpected JSON change")
	}
	return nil
}

func entryAt(doc any, e RecordedEntry) map[string]any {
	for _, k := range append(clonePath(e.Path), e.Name) {
		m, _ := doc.(map[string]any)
		doc = m[k]
	}
	m, _ := doc.(map[string]any)
	return m
}

func decodeUseNumber(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func entryMapKey(path []string, name string) string {
	// Encode with json.Marshal so arbitrary path elements and names (even those
	// containing NUL bytes) never collide.
	parts := make([]string, len(path)+1)
	copy(parts, path)
	parts[len(path)] = name
	b, _ := json.Marshal(parts)
	return string(b)
}

func clonePath(p []string) []string {
	cp := make([]string, len(p))
	copy(cp, p)
	return cp
}
