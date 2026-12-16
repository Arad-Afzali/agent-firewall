package detect

import (
	"fmt"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

const idOversize = "AFW-D012"

type oversize struct{}

// NewOversize returns the AFW-D012 (oversize) detector, which fails closed when
// a tool definition is too large or too deeply nested to inspect fully.
func NewOversize() Detector { return oversize{} }

func (oversize) ID() string { return idOversize }

// CheckText returns nil; single strings are scanned completely in overlapping
// chunks. Oversize tool outputs are reported by CheckResult when WalkResult
// stops early.
func (oversize) CheckText(server, tool, field, text string) []Finding { return nil }

// CheckTool emits a High finding when walking t stops early because the tool
// exceeds maxWalkNodes strings or maxWalkDepth nesting levels.
func (oversize) CheckTool(server string, t mcp.Tool) []Finding {
	reason, stoppedField := walkToolTracked(t, nil)
	if reason == "" {
		return nil
	}
	return []Finding{oversizeFinding(server, t.Name, stoppedField, reason)}
}

func oversizeFinding(server, tool, field, reason string) Finding {
	var msg, ev string
	switch reason {
	case "depth":
		msg = fmt.Sprintf("Definition exceeded maximum nesting depth (%d) and could not be inspected fully.", maxWalkDepth)
		ev = fmt.Sprintf("depth > %d at %s", maxWalkDepth, field)
	default:
		msg = fmt.Sprintf("Definition exceeded maximum string field count (%d) and could not be inspected fully.", maxWalkNodes)
		ev = fmt.Sprintf("fields > %d at %s", maxWalkNodes, field)
	}
	return Finding{
		Rule:     idOversize,
		Severity: High,
		Server:   server,
		Tool:     tool,
		Field:    field,
		Message:  msg,
		Evidence: SanitizeEvidence(ev),
	}
}
