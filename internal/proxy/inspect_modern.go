package proxy

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
)

// checkSubscriptionsListenRequest validates subscriptions/listen params and
// checks any resourceSubscriptions URIs together against the flow gate.
func (f *FlowInspector) checkSubscriptionsListenRequest(ctx context.Context, m *jsonrpc.Message) Decision {
	obj, ok := decodeJSONObject(m.Params)
	if !ok {
		return f.rejectBadParams(m, m.Method)
	}
	notifObj, ok := decodeJSONObject(obj["notifications"])
	if !ok {
		return f.rejectBadParams(m, m.Method)
	}
	rawSubs, present := notifObj["resourceSubscriptions"]
	if !present {
		return Decision{}
	}
	trimmed := bytes.TrimSpace(rawSubs)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return f.rejectBadParams(m, m.Method)
	}
	var rawItems []json.RawMessage
	if json.Unmarshal(trimmed, &rawItems) != nil {
		return f.rejectBadParams(m, m.Method)
	}
	if len(rawItems) == 0 {
		return Decision{}
	}
	uris := make([]string, 0, len(rawItems))
	for _, item := range rawItems {
		uri, ok := decodeNonEmptyString(item)
		if !ok {
			return f.rejectBadParams(m, m.Method)
		}
		uris = append(uris, uri)
	}

	var labels []flow.Label
	seen := make(map[flow.Label]bool, 3)
	noHostCheck := true
	for _, uri := range uris {
		listed := f.isListedURI(uri)
		if !listed || maybeWebURI(uri) {
			noHostCheck = false
		}
		for _, l := range f.labeler.ResourceLabels(f.cfg.Server, uri, listed) {
			if !seen[l] {
				seen[l] = true
				labels = append(labels, l)
			}
		}
	}
	return f.checkNonToolCall(ctx, m, labels, noHostCheck)
}

// checkTaskNotification scans a server-pushed notifications/tasks payload,
// which carries a tool result. Because a notification has no id to answer, a
// withheld notification (block mode or session state save failure in enforce)
// is dropped.
func (f *FlowInspector) checkTaskNotification(ctx context.Context, m *jsonrpc.Message) Decision {
	const method = "notifications/tasks"
	tracker := &markTracker{f: f, tool: method}
	var findings []detect.Finding
	var undecodable bool
	trimmed := bytes.TrimSpace(m.Params)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		var err error
		findings, err = detect.CheckRawObject(f.detectors, f.cfg.Server, method, m.Params)
		undecodable = err != nil
	}
	taintRules := f.recordOutputFindings(ctx, tracker, method, findings, undecodable)
	if tracker.err != nil {
		if f.cfg.Mode == Monitor {
			return Decision{}
		}
		return DropMessage()
	}
	if f.policy.OnInjectedOutput == policy.InjectedOutputBlock && len(taintRules) > 0 {
		if f.cfg.Mode == Monitor {
			return Decision{}
		}
		return DropMessage()
	}
	return Decision{}
}
