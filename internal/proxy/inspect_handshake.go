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
)

// checkInitializeResponse scans server instructions and all other fields of an
// initialize result. Instructions with a finding >= hideAt are removed while
// keeping every other field unchanged. Lower tainting findings in instructions
// and any tainting findings in other fields mark the session tainted. Clean
// initialize results are forwarded byte for byte.
func (f *FlowInspector) checkInitializeResponse(ctx context.Context, m *jsonrpc.Message) Decision {
	instFindings, otherFindings, hasInst, err := detect.CheckInitializeResult(f.detectors, f.cfg.Server, m.Result)
	tracker := &markTracker{f: f, tool: "initialize"}
	if err != nil {
		return f.finishOutputResponse(ctx, m, tracker, "initialize", nil, true, false)
	}

	hideHits := f.dedupHidingFindings(instFindings)
	stripInst := hasInst && len(hideHits) > 0
	if stripInst {
		f.reportHiddenInstructions(hideHits)
	}

	var taintCheck []detect.Finding
	if !stripInst {
		taintCheck = append(taintCheck, instFindings...)
	}
	taintCheck = append(taintCheck, otherFindings...)
	if len(taintCheck) > 0 {
		f.recordOutputFindings(ctx, tracker, "initialize", taintCheck, false)
		if tracker.err != nil {
			if f.cfg.Mode == Monitor {
				return Decision{}
			}
			return ReplaceWith(withholdSessionStateReply(m.ID, false))
		}
	}

	if !stripInst || f.cfg.Mode == Monitor {
		return Decision{}
	}
	var rest map[string]json.RawMessage
	if err := json.Unmarshal(m.Result, &rest); err != nil || rest == nil {
		return ReplaceWith(errorReply(m.ID, codeInternal, "afw: could not rewrite initialize result"))
	}
	delete(rest, "instructions")
	res, err := json.Marshal(rest)
	if err != nil {
		return ReplaceWith(errorReply(m.ID, codeInternal, "afw: could not rewrite initialize result"))
	}
	return ReplaceWith(&jsonrpc.Message{JSONRPC: m.JSONRPC, ID: m.ID, Result: res})
}

func (f *FlowInspector) reportHiddenInstructions(hits []detect.Finding) {
	rules := make([]string, 0, len(hits))
	for _, h := range hits {
		rules = append(rules, h.Rule)
		detail := fmt.Sprintf("field %s: %s", sanitizeField(h.Field, 80), h.Message)
		if f.cfg.Mode == Monitor {
			detail = "monitor: " + detail
		}
		f.logEvent(audit.Event{
			Event:    "instructions.hide",
			Rule:     h.Rule,
			Evidence: h.Evidence,
			Detail:   detail,
		})
	}
	verb := "are hidden"
	if f.cfg.Mode == Monitor {
		verb = "would be hidden"
	}
	f.warn("instructions of %s %s (%s)",
		strconv.Quote(pin.Sanitize(f.cfg.Server, 80)),
		verb,
		strings.Join(rules, ", "))
}
