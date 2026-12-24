package detect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// CheckRawObject runs every detector in ds on every string and unusual object
// key of a JSON object (such as list entries or responses to other methods).
// An empty object produces no findings and no error. Non-object or malformed
// JSON returns an error so the caller can treat it as undecodable.
func CheckRawObject(ds []Detector, server, tool string, raw json.RawMessage) ([]Finding, error) {
	fields, err := decodeRawObject(raw, "result")
	if err != nil {
		return nil, err
	}
	return checkOutput(ds, server, tool, func(w *walker) {
		w.walkRawMap("", fields, 1)
	}), nil
}

// CheckResourceResult scans a resources/read result
// ({"contents":[{uri, mimeType, text or blob}]}). Blob fields follow
// walkBinary; extra fields are walked as JSON. An error means the result
// could not be inspected.
func CheckResourceResult(ds []Detector, server, tool string, raw json.RawMessage) ([]Finding, error) {
	fields, err := decodeRawObject(raw, "resource result")
	if err != nil {
		return nil, err
	}
	var items []map[string]json.RawMessage
	if contentsRaw, ok := fields["contents"]; ok {
		var rawItems []json.RawMessage
		if err := json.Unmarshal(contentsRaw, &rawItems); err != nil {
			return nil, fmt.Errorf("detect: resource result contents: %w", err)
		}
		if rawItems == nil {
			return nil, errors.New("detect: resource result contents is not an array")
		}
		items = make([]map[string]json.RawMessage, len(rawItems))
		for i, itemRaw := range rawItems {
			obj, err := decodeRawObject(itemRaw, fmt.Sprintf("resource contents[%d]", i))
			if err != nil {
				return nil, err
			}
			items[i] = obj
		}
		delete(fields, "contents")
	}
	return checkOutput(ds, server, tool, func(w *walker) {
		for i, item := range items {
			w.walkResourceContent(fmt.Sprintf("contents[%d]", i), item)
		}
		w.walkRawMap("", fields, 1)
	}), nil
}

func (w *walker) walkResourceContent(prefix string, item map[string]json.RawMessage) {
	for _, k := range sortedRawKeys(item) {
		if w.stoppedReason != "" {
			return
		}
		w.emitKey(prefix, k)
		var v any
		if json.Unmarshal(item[k], &v) != nil {
			continue
		}
		path := joinPath(prefix, k)
		if k == "blob" {
			w.walkBinary(path, v)
			continue
		}
		w.walkAny(path, v, 2)
	}
}

type promptMessage struct {
	single   bool
	contents []mcp.Content
	rest     map[string]json.RawMessage
}

// CheckPromptResult scans a prompts/get result ({description, messages}) and
// returns findings along with the URIs of any embedded resource content items
// (items with a "resource" field or type). Message content may be a single content object
// or a list; each item follows the same rules as tool content.
func CheckPromptResult(ds []Detector, server, tool string, raw json.RawMessage) (findings []Finding, resourceURIs []string, err error) {
	fields, err := decodeRawObject(raw, "prompt result")
	if err != nil {
		return nil, nil, err
	}
	var msgs []promptMessage
	if msgRaw, ok := fields["messages"]; ok {
		var rawMsgs []json.RawMessage
		if err := json.Unmarshal(msgRaw, &rawMsgs); err != nil {
			return nil, nil, fmt.Errorf("detect: prompt result messages: %w", err)
		}
		if rawMsgs == nil {
			return nil, nil, errors.New("detect: prompt result messages is not an array")
		}
		msgs = make([]promptMessage, 0, len(rawMsgs))
		for i, rm := range rawMsgs {
			pm, uris, err := decodePromptMessage(rm, i)
			resourceURIs = append(resourceURIs, uris...)
			if err != nil {
				return nil, resourceURIs, err
			}
			msgs = append(msgs, pm)
		}
		delete(fields, "messages")
	}
	findings = checkOutput(ds, server, tool, func(w *walker) {
		for i, pm := range msgs {
			prefix := fmt.Sprintf("messages[%d]", i)
			if pm.single {
				w.walkContent(prefix+".content", pm.contents[0])
			} else {
				for j, c := range pm.contents {
					w.walkContent(fmt.Sprintf("%s.content[%d]", prefix, j), c)
				}
			}
			w.walkRawMap(prefix, pm.rest, 2)
		}
		w.walkRawMap("", fields, 1)
	})
	return findings, resourceURIs, nil
}

func decodePromptMessage(raw json.RawMessage, idx int) (promptMessage, []string, error) {
	obj, err := decodeRawObject(raw, fmt.Sprintf("prompt messages[%d]", idx))
	if err != nil {
		return promptMessage{}, nil, err
	}
	pm := promptMessage{rest: obj}
	cRaw, ok := obj["content"]
	if !ok {
		return pm, nil, nil
	}
	delete(obj, "content")
	trimmed := bytes.TrimSpace(cRaw)
	switch {
	case len(trimmed) > 0 && trimmed[0] == '[':
		if err := json.Unmarshal(trimmed, &pm.contents); err != nil {
			return promptMessage{}, nil, fmt.Errorf("detect: prompt messages[%d].content: %w", idx, err)
		}
	case len(trimmed) > 0 && trimmed[0] == '{':
		var one mcp.Content
		if err := json.Unmarshal(trimmed, &one); err != nil {
			return promptMessage{}, nil, fmt.Errorf("detect: prompt messages[%d].content: %w", idx, err)
		}
		pm.single = true
		pm.contents = []mcp.Content{one}
	default:
		return promptMessage{}, nil, fmt.Errorf("detect: prompt messages[%d].content must be an object or array", idx)
	}
	var uris []string
	for _, c := range pm.contents {
		// A client may not care about the type, so the field alone counts.
		if _, ok := c.Extra["resource"]; ok || c.Type == "resource" {
			uris = append(uris, embeddedResourceURI(c))
		}
	}
	return pm, uris, nil
}

func embeddedResourceURI(c mcp.Content) string {
	raw, ok := c.Extra["resource"]
	if !ok {
		return ""
	}
	var res struct {
		URI string `json:"uri"`
	}
	if json.Unmarshal(raw, &res) != nil {
		return ""
	}
	return res.URI
}

// CheckInitializeResult scans an initialize result, keeping findings on the
// "instructions" field separate from findings on all other fields so the proxy
// can strip instructions when needed while still tainting on other strings.
func CheckInitializeResult(ds []Detector, server string, raw json.RawMessage) (instFindings, otherFindings []Finding, hasInstructions bool, err error) {
	return CheckInstructionsResult(ds, server, "initialize", raw)
}

// CheckInstructionsResult scans a result that may carry server "instructions"
// (such as initialize or server/discover), keeping findings on "instructions"
// separate from findings on all other fields and tagging every finding with
// method.
func CheckInstructionsResult(ds []Detector, server, method string, raw json.RawMessage) (instFindings, otherFindings []Finding, hasInstructions bool, err error) {
	if method == "" {
		method = "initialize"
	}
	fields, err := decodeRawObject(raw, method+" result")
	if err != nil {
		return nil, nil, false, err
	}
	if instRaw, ok := fields["instructions"]; ok {
		hasInstructions = true
		delete(fields, "instructions")
		var v any
		if json.Unmarshal(instRaw, &v) == nil {
			instFindings = checkOutput(ds, server, method, func(w *walker) {
				w.walkAny("instructions", v, 1)
			})
		}
	}
	if len(fields) > 0 {
		otherFindings = checkOutput(ds, server, method, func(w *walker) {
			w.walkRawMap("", fields, 1)
		})
	}
	return instFindings, otherFindings, hasInstructions, nil
}

func decodeRawObject(raw json.RawMessage, what string) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, fmt.Errorf("detect: %s: %w", what, err)
	}
	if fields == nil {
		return nil, fmt.Errorf("detect: %s is not an object", what)
	}
	return fields, nil
}
