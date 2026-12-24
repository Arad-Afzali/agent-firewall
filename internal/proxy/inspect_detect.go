package proxy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
)

const ruleUndecodable = "undecodable-result"

// checkList inspects each tool in a tools/list response, remembers every
// definition and hidden verdict, and removes hidden tools in enforce mode.
func (f *FlowInspector) checkList(m *jsonrpc.Message) Decision {
	rest, raws, tools, err := splitToolList(m.Result)
	if err != nil {
		detail := "tools/list result could not be read: " + pin.Sanitize(err.Error(), 200)
		if f.cfg.Mode == Monitor {
			detail = "monitor: " + detail
		}
		f.logEvent(audit.Event{Event: "frame.drop", Detail: detail})
		f.warn("could not read the tools/list result of %s", shellArg(f.cfg.Server))
		if f.cfg.Mode == Monitor {
			return Decision{}
		}
		return ReplaceWith(errorReply(m.ID, codeInternal, "afw: could not check the tool list, blocked"))
	}

	hideIdx := make(map[int]bool)
	batch := make(map[string]listedToolEntry, len(tools))
	others, version := f.peers.load()
	compare := f.comparer(others, f.withEarlierTools(tools))
	for i, t := range tools {
		hits := f.hidingFindings(t, compare(t))
		hidden := len(hits) > 0
		if hidden {
			hideIdx[i] = true
			f.reportHiddenTool(t.Name, hits)
		}
		// If one list names the same tool twice, remember it as hidden when
		// any copy in that list is hidden.
		if prev, exists := batch[t.Name]; exists && prev.hidden {
			continue
		}
		batch[t.Name] = listedToolEntry{tool: t, hidden: hidden, names: version}
	}
	for i, t := range tools {
		if batch[t.Name].hidden {
			hideIdx[i] = true
		}
	}

	// Lists may be paged, so add and overwrite by name without clearing.
	f.mu.Lock()
	f.lists++
	for name, entry := range batch {
		entry.list = f.lists
		f.tools[name] = entry
	}
	f.mu.Unlock()

	if f.cfg.Mode == Monitor || len(hideIdx) == 0 {
		return Decision{}
	}
	return filterList(m, rest, "tools", raws, func(i int) bool { return hideIdx[i] })
}

// hidingFindings runs static detectors on t, adds the findings from the
// comparison with other servers, and returns one finding per rule that reaches
// or exceeds f.hideAt.
func (f *FlowInspector) hidingFindings(t mcp.Tool, cross []detect.Finding) []detect.Finding {
	return f.dedupHidingFindings(append(detect.CheckTool(f.detectors, f.cfg.Server, t), cross...))
}

// dedupHidingFindings returns at most one finding per rule for findings at or
// above f.hideAt.
func (f *FlowInspector) dedupHidingFindings(findings []detect.Finding) []detect.Finding {
	var hits []detect.Finding
	seen := make(map[string]bool)
	for _, hit := range findings {
		if hit.Severity < f.hideAt || seen[hit.Rule] {
			continue
		}
		seen[hit.Rule] = true
		hits = append(hits, hit)
	}
	return hits
}

func (f *FlowInspector) reportHiddenTool(tool string, hits []detect.Finding) {
	rules := make([]string, 0, len(hits))
	for _, h := range hits {
		rules = append(rules, h.Rule)
		detail := fmt.Sprintf("field %s: %s", sanitizeField(h.Field, 80), h.Message)
		if f.cfg.Mode == Monitor {
			detail = "monitor: " + detail
		}
		f.logEvent(audit.Event{
			Event:    "list.hide",
			Tool:     tool,
			Rule:     h.Rule,
			Evidence: h.Evidence,
			Detail:   detail,
		})
	}
	verb := "is hidden"
	if f.cfg.Mode == Monitor {
		verb = "would be hidden"
	}
	f.warn("tool %s of %s %s (%s)",
		strconv.Quote(pin.Sanitize(tool, 80)),
		strconv.Quote(pin.Sanitize(f.cfg.Server, 80)),
		verb,
		strings.Join(rules, ", "))
}

// checkCallResponse marks session flags by tool label and scans every
// tools/call response (including isError results and JSON-RPC error responses)
// before the client receives it.
func (f *FlowInspector) checkCallResponse(ctx context.Context, m *jsonrpc.Message, toolName string) Decision {
	tool, _, _ := f.lookupTool(toolName)
	labels := f.labeler.Labels(f.cfg.Server, tool)

	tracker := &markTracker{f: f, tool: toolName}
	markLabels(ctx, tracker, labels)

	findings, undecodable := f.scanCallResponse(m, toolName)
	return f.finishOutputResponse(ctx, m, tracker, "tools/call", findings, undecodable, true)
}

func markLabels(ctx context.Context, tracker *markTracker, labels []flow.Label) {
	if slices.Contains(labels, flow.SourceUntrusted) {
		tracker.mark(ctx, flow.SourceUntrusted, "")
	}
	if slices.Contains(labels, flow.DataPrivate) {
		tracker.mark(ctx, flow.DataPrivate, "")
	}
}

// finishOutputResponse records findings, saves any taint marks, and enforces
// session-state failure and block mode. When useCallResult is true (tools/call
// and tasks/result), withheld responses use an isError tool result; otherwise
// they use a JSON-RPC -32603 error.
func (f *FlowInspector) finishOutputResponse(
	ctx context.Context,
	m *jsonrpc.Message,
	tracker *markTracker,
	method string,
	findings []detect.Finding,
	undecodable bool,
	useCallResult bool,
) Decision {
	taintRules := f.recordOutputFindings(ctx, tracker, method, findings, undecodable)
	if tracker.err != nil {
		if f.cfg.Mode == Monitor {
			return Decision{}
		}
		return ReplaceWith(withholdSessionStateReply(m.ID, useCallResult))
	}
	if f.policy.OnInjectedOutput == policy.InjectedOutputBlock && len(taintRules) > 0 {
		if f.cfg.Mode == Monitor {
			return Decision{}
		}
		return ReplaceWith(withholdBlockedReply(m.ID, taintRules, useCallResult))
	}
	return Decision{}
}

func (f *FlowInspector) scanCallResponse(m *jsonrpc.Message, toolName string) (findings []detect.Finding, undecodable bool) {
	if m.Error != nil {
		return detect.CheckError(f.detectors, f.cfg.Server, toolName, m.Error.Message, m.Error.Data), false
	}
	findings, err := detect.CheckRawResult(f.detectors, f.cfg.Server, toolName, m.Result)
	return findings, err != nil
}

// recordOutputFindings logs output.flag once per rule and marks SourceUntrusted
// for tainting rules or an undecodable result. For the other rules the evidence
// and the full field path stay out of the log: a piece of an encoded blob or an
// object key can come from a private file.
func (f *FlowInspector) recordOutputFindings(
	ctx context.Context,
	tracker *markTracker,
	method string,
	findings []detect.Finding,
	undecodable bool,
) []string {
	seen := make(map[string]bool)
	var taintRules []string
	for _, hit := range findings {
		if seen[hit.Rule] {
			continue
		}
		seen[hit.Rule] = true
		taints := isTaintingRule(hit.Rule)
		field, _, _ := strings.Cut(hit.Field, ".")
		ev := ""
		if taints {
			field, ev = hit.Field, hit.Evidence
			taintRules = append(taintRules, hit.Rule)
		}
		f.logEvent(audit.Event{
			Event:    "output.flag",
			Tool:     tracker.tool,
			Rule:     hit.Rule,
			Evidence: ev,
			Detail:   fmt.Sprintf("field %s: %s", sanitizeField(field, 80), hit.Message),
		})
		if taints {
			tracker.mark(ctx, flow.SourceUntrusted, hit.Rule)
		}
	}
	if undecodable {
		f.logEvent(audit.Event{
			Event:  "output.flag",
			Tool:   tracker.tool,
			Rule:   ruleUndecodable,
			Detail: sanitizeField(method, 80) + " result could not be decoded and was treated as untrusted",
		})
		taintRules = append(taintRules, ruleUndecodable)
		tracker.mark(ctx, flow.SourceUntrusted, ruleUndecodable)
	}
	return taintRules
}

// isTaintingRule reports whether rule marks the session as tainted. AFW-D012
// is included so an output too big to inspect fully does not count as clean.
func isTaintingRule(rule string) bool {
	switch rule {
	case "AFW-D001", "AFW-D002", "AFW-D004", "AFW-D010", "AFW-D012":
		return true
	}
	return false
}

// markTracker applies session marks for one tools/call response, logging
// session.mark only when a flag rises from false to true.
type markTracker struct {
	f      *FlowInspector
	tool   string
	loaded bool
	state  flow.State
	err    error
}

func (t *markTracker) loadOnce(ctx context.Context) {
	if t.loaded || t.f.cfg.Store == nil {
		return
	}
	t.loaded = true
	if s, err := t.f.cfg.Store.Load(ctx); err == nil {
		t.state = s
	}
}

func (t *markTracker) mark(ctx context.Context, label flow.Label, rule string) {
	t.loadOnce(ctx)
	var after flow.State
	var err error
	if t.f.cfg.Store == nil {
		err = errors.New("session store is not available")
	} else {
		after, err = t.f.cfg.Store.Mark(ctx, label, flow.Event{
			Server: t.f.cfg.Server,
			Tool:   t.tool,
			Rule:   rule,
		})
	}
	if err != nil {
		if t.err == nil {
			t.err = err
		}
		prefix := ""
		if t.f.cfg.Mode == Monitor {
			prefix = "monitor: "
		}
		t.f.logEvent(audit.Event{
			Event:  "session.mark",
			Tool:   t.tool,
			Rule:   rule,
			Detail: prefix + "failed to save session state: " + pin.Sanitize(err.Error(), 200),
		})
		t.f.warn("could not save session state for %s: %s", shellArg(t.f.cfg.Server), pin.Sanitize(err.Error(), 200))
		return
	}
	if flagRaised(t.state, after, label) {
		t.f.logEvent(audit.Event{
			Event:  "session.mark",
			Tool:   t.tool,
			Rule:   rule,
			Detail: "marked " + string(label),
		})
	}
	t.state = after
}

func flagRaised(before, after flow.State, label flow.Label) bool {
	switch label {
	case flow.SourceUntrusted:
		return !before.Tainted && after.Tainted
	case flow.DataPrivate:
		return !before.Private && after.Private
	}
	return false
}

// sanitizeField replaces non-printable runes with '?' and caps the result at
// maxBytes bytes on a UTF-8 rune boundary.
func sanitizeField(s string, maxBytes int) string {
	const ellipsis = "..."
	var b strings.Builder
	safeLen := 0
	truncated := false
	for _, r := range s {
		if !unicode.IsPrint(r) {
			r = '?'
		}
		if b.Len()+utf8.RuneLen(r) > maxBytes {
			truncated = true
			break
		}
		b.WriteRune(r)
		if b.Len() <= maxBytes-len(ellipsis) {
			safeLen = b.Len()
		}
	}
	if !truncated {
		return b.String()
	}
	return b.String()[:safeLen] + ellipsis
}
