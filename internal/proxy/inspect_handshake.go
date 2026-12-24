package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
)

// checkHandshakeResponse scans server instructions and all other fields of an
// initialize or server/discover result. Instructions with a finding >= hideAt
// are removed while keeping every other field unchanged. Lower tainting
// findings in instructions and any tainting findings in other fields mark the
// session tainted (and withhold under on_injected_output=block). Clean results
// are forwarded byte for byte.
func (f *FlowInspector) checkHandshakeResponse(ctx context.Context, m *jsonrpc.Message, method string) Decision {
	instFindings, otherFindings, hasInst, err := detect.CheckInstructionsResult(f.detectors, f.cfg.Server, method, m.Result)
	tracker := &markTracker{f: f, tool: method}
	if err != nil {
		return f.finishOutputResponse(ctx, m, tracker, method, nil, true, false)
	}

	hideHits := f.dedupHidingFindings(instFindings)
	stripInst := hasInst && len(hideHits) > 0
	if stripInst {
		f.reportHiddenInstructions(method, hideHits)
	}

	var taintCheck []detect.Finding
	if !stripInst {
		taintCheck = append(taintCheck, instFindings...)
	}
	taintCheck = append(taintCheck, otherFindings...)
	if len(taintCheck) > 0 {
		taintRules := f.recordOutputFindings(ctx, tracker, method, taintCheck, false)
		if tracker.err != nil {
			if f.cfg.Mode == Monitor {
				return Decision{}
			}
			return ReplaceWith(withholdSessionStateReply(m.ID, false))
		}
		if f.policy.OnInjectedOutput == policy.InjectedOutputBlock && len(taintRules) > 0 {
			if f.cfg.Mode == Monitor {
				return Decision{}
			}
			return ReplaceWith(withholdBlockedReply(m.ID, taintRules, false))
		}
	}

	if !stripInst || f.cfg.Mode == Monitor {
		return Decision{}
	}
	var rest map[string]json.RawMessage
	if err := json.Unmarshal(m.Result, &rest); err != nil || rest == nil {
		return ReplaceWith(errorReply(m.ID, codeInternal, fmt.Sprintf("afw: could not rewrite %s result", method)))
	}
	delete(rest, "instructions")
	res, err := json.Marshal(rest)
	if err != nil {
		return ReplaceWith(errorReply(m.ID, codeInternal, fmt.Sprintf("afw: could not rewrite %s result", method)))
	}
	return ReplaceWith(&jsonrpc.Message{JSONRPC: m.JSONRPC, ID: m.ID, Result: res})
}

func (f *FlowInspector) reportHiddenInstructions(method string, hits []detect.Finding) {
	rules := make([]string, 0, len(hits))
	for _, h := range hits {
		rules = append(rules, h.Rule)
		detail := fmt.Sprintf("field %s: %s", sanitizeField(h.Field, 80), h.Message)
		if f.cfg.Mode == Monitor {
			detail = "monitor: " + detail
		}
		f.logEvent(audit.Event{
			Event:    "instructions.hide",
			Tool:     method,
			Rule:     h.Rule,
			Evidence: h.Evidence,
			Detail:   detail,
		})
	}
	verb := "are hidden"
	if f.cfg.Mode == Monitor {
		verb = "would be hidden"
	}
	f.warn("%s instructions of %s %s (%s)",
		method,
		strconv.Quote(pin.Sanitize(f.cfg.Server, 80)),
		verb,
		strings.Join(rules, ", "))
}
