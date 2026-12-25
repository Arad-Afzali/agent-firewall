package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
)

const (
	// Cap remembered resource URIs so a malicious server cannot exhaust memory
	// with huge or endless resources/list pages.
	maxListedURIs     = 10000
	maxListedURIBytes = 8 * 1024
)

func (f *FlowInspector) checkResourceRequest(ctx context.Context, m *jsonrpc.Message) Decision {
	uri, ok := extractStringParam(m.Params, "uri")
	if !ok {
		return f.rejectBadParams(m, m.Method)
	}
	listed := f.isListedURI(uri)
	labels := f.labeler.ResourceLabels(f.cfg.Server, uri, listed)
	return f.checkNonToolCall(ctx, m, labels, listed && !maybeWebURI(uri))
}

func (f *FlowInspector) checkPromptRequest(ctx context.Context, m *jsonrpc.Message) Decision {
	if _, ok := extractStringParam(m.Params, "name"); !ok {
		return f.rejectBadParams(m, m.Method)
	}
	labels := f.labeler.PromptLabels(f.cfg.Server)
	return f.checkNonToolCall(ctx, m, labels, false)
}

// maybeWebURI reports whether uri can name a host on the network. Unknown
// schemes such as note: do not; what cannot be parsed may.
func maybeWebURI(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return true
	}
	switch strings.ToLower(u.Scheme) {
	case "", "http", "https", "ws", "wss", "ftp", "ftps", "sftp", "ssh", "file":
		return true
	}
	// Such as git+https://host or fetch:https://host.
	return strings.Contains(u.Scheme, "+") || strings.Contains(uri[len(u.Scheme)+1:], ":")
}

func (f *FlowInspector) checkNonToolCall(ctx context.Context, m *jsonrpc.Message, labels []flow.Label, noHostCheck bool) Decision {
	call := flow.Call{
		Server: f.cfg.Server,
		Tool:   mcp.Tool{Name: m.Method},
		Labels: labels,
		Args:   stripProtocolParams(m.Params),
		Dir:    f.cfg.Dir,

		NoHostCheck: noHostCheck,
	}
	res := f.gate.Check(ctx, call)
	if res.Action == flow.Allow {
		return Decision{}
	}
	return f.denyOrAsk(m.ID, call, res, false)
}

// stripProtocolParams leaves out top-level _meta, inputResponses and
// requestState from non-tool params before flow checks and approval hashing:
// clients put progress tokens, trace ids and website URLs there, not the model.
// If params cannot be rebuilt, raw is returned unchanged.
func stripProtocolParams(raw json.RawMessage) json.RawMessage {
	obj, ok := decodeJSONObject(raw)
	if !ok {
		return raw
	}
	_, hasMeta := obj["_meta"]
	_, hasResp := obj["inputResponses"]
	_, hasState := obj["requestState"]
	if !hasMeta && !hasResp && !hasState {
		return raw
	}
	delete(obj, "_meta")
	delete(obj, "inputResponses")
	delete(obj, "requestState")
	b, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return b
}

func (f *FlowInspector) rejectBadParams(m *jsonrpc.Message, method string) Decision {
	if f.cfg.Mode == Monitor {
		f.logEvent(audit.Event{
			Event:      "call.allow",
			Tool:       method,
			Rule:       "bad-args",
			ArgsSHA256: audit.HashArgs(m.Params),
			Detail:     "monitor: would deny; " + method + " params could not be read",
		})
		return Decision{}
	}
	f.logEvent(audit.Event{
		Event:      "call.deny",
		Tool:       method,
		Rule:       "bad-args",
		ArgsSHA256: audit.HashArgs(m.Params),
		Detail:     method + " params could not be read",
	})
	return AnswerWith(errorReply(m.ID, codeInvalidParams, fmt.Sprintf("afw: could not read %s params, blocked", method)))
}

// extractStringParam verifies raw is a JSON object with a non-empty string
// value at key. Missing, null, or non-string fields return false.
func extractStringParam(raw json.RawMessage, key string) (string, bool) {
	obj, ok := decodeJSONObject(raw)
	if !ok {
		return "", false
	}
	v, ok := obj[key]
	if !ok {
		return "", false
	}
	return decodeNonEmptyString(v)
}

func (f *FlowInspector) isListedURI(uri string) bool {
	f.mu.RLock()
	_, ok := f.listedURIs[uri]
	f.mu.RUnlock()
	return ok
}

func (f *FlowInspector) rememberListedURIs(kept []string, hidden map[string]bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for uri := range hidden {
		delete(f.listedURIs, uri)
	}
	for _, uri := range kept {
		if uri == "" || len(uri) > maxListedURIBytes || hidden[uri] {
			continue
		}
		if _, exists := f.listedURIs[uri]; exists {
			continue
		}
		if len(f.listedURIs) >= maxListedURIs {
			break
		}
		f.listedURIs[uri] = struct{}{}
	}
}

func (f *FlowInspector) checkResourceReadResponse(ctx context.Context, m *jsonrpc.Message) Decision {
	tracker := &markTracker{f: f, tool: "resources/read"}
	// Response marking only inspects SourceUntrusted and DataPrivate, never
	// SinkEgress, so passing listed=true selects the right source/data labels.
	markLabels(ctx, tracker, f.labeler.ResourceLabels(f.cfg.Server, "", true))

	var findings []detect.Finding
	var undecodable bool
	if m.Error != nil {
		findings = detect.CheckError(f.detectors, f.cfg.Server, "resources/read", m.Error.Message, m.Error.Data)
	} else {
		var err error
		findings, err = detect.CheckResourceResult(f.detectors, f.cfg.Server, "resources/read", m.Result)
		undecodable = err != nil
	}
	return f.finishOutputResponse(ctx, m, tracker, "resources/read", findings, undecodable, false)
}

func (f *FlowInspector) checkPromptGetResponse(ctx context.Context, m *jsonrpc.Message) Decision {
	tracker := &markTracker{f: f, tool: "prompts/get"}
	markLabels(ctx, tracker, f.labeler.PromptLabels(f.cfg.Server))

	var findings []detect.Finding
	var undecodable bool
	if m.Error != nil {
		findings = detect.CheckError(f.detectors, f.cfg.Server, "prompts/get", m.Error.Message, m.Error.Data)
	} else {
		var uris []string
		var err error
		findings, uris, err = detect.CheckPromptResult(f.detectors, f.cfg.Server, "prompts/get", m.Result)
		undecodable = err != nil
		if undecodable {
			uris = append(uris, "") // the part we could not read may hold a resource
		}
		// Prompts embedding resource items also mark by ResourceLabels without
		// egress, deduplicated across items so the store lock is taken once.
		var needUntrusted, needPrivate bool
		for _, uri := range uris {
			rl := f.labeler.ResourceLabels(f.cfg.Server, uri, true)
			if slices.Contains(rl, flow.SourceUntrusted) {
				needUntrusted = true
			}
			if slices.Contains(rl, flow.DataPrivate) {
				needPrivate = true
			}
		}
		if needUntrusted {
			tracker.mark(ctx, flow.SourceUntrusted, "")
		}
		if needPrivate {
			tracker.mark(ctx, flow.DataPrivate, "")
		}
	}
	return f.finishOutputResponse(ctx, m, tracker, "prompts/get", findings, undecodable, false)
}

func (f *FlowInspector) checkTaskResultResponse(ctx context.Context, m *jsonrpc.Message) Decision {
	// Labels were already marked when the originating tools/call was answered.
	tracker := &markTracker{f: f, tool: ""}
	findings, undecodable := f.scanCallResponse(m, "")
	return f.finishOutputResponse(ctx, m, tracker, "tasks/result", findings, undecodable, true)
}

func (f *FlowInspector) checkGenericResponse(ctx context.Context, m *jsonrpc.Message, method string) Decision {
	tool := pin.Sanitize(method, 80)
	tracker := &markTracker{f: f, tool: tool}
	var findings []detect.Finding
	var undecodable bool
	if m.Error != nil {
		findings = detect.CheckError(f.detectors, f.cfg.Server, tool, m.Error.Message, m.Error.Data)
	} else if !bytes.Equal(m.Result, []byte("null")) { // null holds no text
		var err error
		findings, err = detect.CheckRawObject(f.detectors, f.cfg.Server, tool, m.Result)
		undecodable = err != nil
	}
	return f.finishOutputResponse(ctx, m, tracker, method, findings, undecodable, false)
}

// checkEntryList scans resources/list, resources/templates/list, and
// prompts/list entries individually, removes entries with findings >= hideAt,
// taints if a shown entry tripped a tainting rule, and remembers kept URIs
// when trackURIs is true.
func (f *FlowInspector) checkEntryList(ctx context.Context, m *jsonrpc.Message, key, kind, method string, trackURIs bool) Decision {
	rest, raws, err := splitList(m.Result, key)
	if err != nil {
		return f.badListResult(m, kind, method, err)
	}

	hideIdx := make(map[int]bool)
	hiddenURIs := make(map[string]bool)
	var keptURIs []string
	var shownTaint []detect.Finding

	for i, raw := range raws {
		entryName, uri, ok := extractEntryMeta(raw)
		if !ok {
			return f.badListResult(m, kind, method, fmt.Errorf("%s[%d] is not an object", key, i))
		}
		findings, err := detect.CheckRawObject(f.detectors, f.cfg.Server, entryName, raw)
		if err != nil {
			return f.badListResult(m, kind, method, err)
		}
		hits := f.dedupHidingFindings(findings)
		if len(hits) > 0 {
			hideIdx[i] = true
			if trackURIs && uri != "" {
				hiddenURIs[uri] = true
			}
			f.reportHiddenEntry(kind, entryName, hits)
			continue
		}
		if trackURIs && uri != "" {
			keptURIs = append(keptURIs, uri)
		}
		for _, h := range findings {
			if detect.TaintsSession(h.Rule) {
				shownTaint = append(shownTaint, h)
			}
		}
	}

	// The fields beside the list reach the client too.
	for _, h := range f.scanListRest(rest, key, method) {
		if detect.TaintsSession(h.Rule) {
			shownTaint = append(shownTaint, h)
		}
	}
	if len(shownTaint) > 0 {
		tracker := &markTracker{f: f, tool: method}
		f.recordOutputFindings(ctx, tracker, method, shownTaint, false)
		if tracker.err != nil {
			if f.cfg.Mode == Monitor {
				return Decision{}
			}
			return ReplaceWith(withholdSessionStateReply(m.ID, false))
		}
	}

	if trackURIs {
		f.rememberListedURIs(keptURIs, hiddenURIs)
	}
	if f.cfg.Mode == Monitor || len(hideIdx) == 0 {
		return Decision{}
	}
	return filterList(m, rest, key, raws, func(i int) bool { return hideIdx[i] })
}

func (f *FlowInspector) scanListRest(rest map[string]json.RawMessage, key, method string) []detect.Finding {
	others := maps.Clone(rest)
	delete(others, key)
	if len(others) == 0 {
		return nil
	}
	raw, err := json.Marshal(others)
	if err != nil {
		return nil // cannot happen: every value came out of valid JSON
	}
	findings, _ := detect.CheckRawObject(f.detectors, f.cfg.Server, method, raw)
	return findings
}

func (f *FlowInspector) badListResult(m *jsonrpc.Message, kind, method string, err error) Decision {
	detail := method + " result could not be read: " + pin.Sanitize(err.Error(), 200)
	if f.cfg.Mode == Monitor {
		detail = "monitor: " + detail
	}
	f.logEvent(audit.Event{Event: "frame.drop", Detail: detail})
	f.warn("could not read the %s result of %s", method, shellArg(f.cfg.Server))
	if f.cfg.Mode == Monitor {
		return Decision{}
	}
	return ReplaceWith(errorReply(m.ID, codeInternal, fmt.Sprintf("afw: could not check the %s list, blocked", kind)))
}

func (f *FlowInspector) reportHiddenEntry(kind, entryName string, hits []detect.Finding) {
	rules := make([]string, 0, len(hits))
	for _, h := range hits {
		rules = append(rules, h.Rule)
		detail := fmt.Sprintf("%s field %s: %s", kind, sanitizeField(h.Field, 80), h.Message)
		if f.cfg.Mode == Monitor {
			detail = "monitor: " + detail
		}
		f.logEvent(audit.Event{
			Event:    "list.hide",
			Tool:     entryName,
			Rule:     h.Rule,
			Evidence: h.Evidence,
			Detail:   detail,
		})
	}
	verb := "is hidden"
	if f.cfg.Mode == Monitor {
		verb = "would be hidden"
	}
	f.warn("%s %s of %s %s (%s)",
		kind,
		strconv.Quote(pin.Sanitize(entryName, 80)),
		strconv.Quote(pin.Sanitize(f.cfg.Server, 80)),
		verb,
		strings.Join(rules, ", "))
}

// extractEntryMeta verifies raw is a JSON object and extracts its display
// identifier (name, else uri, else uriTemplate) and its uri string.
func extractEntryMeta(raw json.RawMessage) (entryName, uri string, ok bool) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return "", "", false
	}
	readStr := func(k string) string {
		v, exists := obj[k]
		if !exists {
			return ""
		}
		var s string
		if json.Unmarshal(v, &s) != nil {
			return ""
		}
		return s
	}
	name := readStr("name")
	uri = readStr("uri")
	entryName = name
	if entryName == "" {
		entryName = uri
	}
	if entryName == "" {
		entryName = readStr("uriTemplate")
	}
	return entryName, uri, true
}
