package proxy

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/jsonrpc"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// callErrorResult builds an MCP tools/call result with isError=true so the
// model reads the denial instead of seeing a hidden protocol error
// (ARCHITECTURE §9).
func callErrorResult(id *jsonrpc.ID, text string) *jsonrpc.Message {
	res, _ := json.Marshal(mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{{Type: "text", Text: text}},
	})
	return &jsonrpc.Message{JSONRPC: "2.0", ID: id, Result: res}
}

// denyCallReply formats the §9 blocked-call reply from the rules, fixed
// reason, and optional approval ID. It never includes arguments or tool text.
func denyCallReply(id *jsonrpc.ID, res flow.Result) *jsonrpc.Message {
	rules := strings.Join(res.Rules, ", ")
	if rules == "" {
		rules = "policy"
	}
	reason := res.Reason
	if reason == "" {
		reason = "This call is blocked by policy."
	}
	text := fmt.Sprintf("Blocked by afw (%s): %s Tell the user.", rules, reason)
	if res.ID != "" {
		text += " To allow this one call, they can run: afw allow " + res.ID
	}
	return callErrorResult(id, text)
}

// sessionStateOutputReply withholds a tool result when the session store
// could not be updated in enforce mode.
func sessionStateOutputReply(id *jsonrpc.ID) *jsonrpc.Message {
	return callErrorResult(id, "Blocked by afw (session-state): afw could not save the session state, so it withheld the tool output. Tell the user.")
}

// blockedOutputReply withholds a tool result under on_injected_output=block,
// naming only the rules that fired and nothing from the output.
func blockedOutputReply(id *jsonrpc.ID, rules []string) *jsonrpc.Message {
	joined := strings.Join(rules, ", ")
	if joined == "" {
		joined = "output-blocked"
	}
	text := fmt.Sprintf("Blocked by afw (%s): the tool output triggered injection detection, so afw withheld it. Tell the user.", joined)
	return callErrorResult(id, text)
}
