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
// (ARCHITECTURE §9). It includes resultType="complete" for 2026-07-28 clients;
// older clients ignore unknown result fields.
func callErrorResult(id *jsonrpc.ID, text string) *jsonrpc.Message {
	res, _ := json.Marshal(struct {
		ResultType string        `json:"resultType"`
		Content    []mcp.Content `json:"content"`
		IsError    bool          `json:"isError"`
	}{
		ResultType: "complete",
		Content:    []mcp.Content{{Type: "text", Text: text}},
		IsError:    true,
	})
	return &jsonrpc.Message{JSONRPC: "2.0", ID: id, Result: res}
}

// denyCallText formats the §9 blocked-call text from the rules, fixed reason,
// and optional approval ID. It never includes arguments or tool text.
func denyCallText(res flow.Result) string {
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
	return text
}

// denyReply wraps text as an isError tools/call result or a -32603 error.
func denyReply(id *jsonrpc.ID, text string, isToolCall bool) *jsonrpc.Message {
	if isToolCall {
		return callErrorResult(id, text)
	}
	return errorReply(id, codeInternal, text)
}

// declineCallText formats a denial when the user explicitly declined a call
// via elicitation, without the afw allow hint.
func declineCallText(res flow.Result) string {
	rules := strings.Join(res.Rules, ", ")
	if rules == "" {
		rules = "policy"
	}
	return fmt.Sprintf("Blocked by afw (%s): The user declined this call. Do not try it again.", rules)
}

// noAnswerCallText formats a normal denial with the afw allow hint and a
// reason explaining that nobody answered the prompt.
func noAnswerCallText(res flow.Result, suffix string) string {
	cp := res
	if cp.Reason == "" {
		cp.Reason = suffix
	} else {
		cp.Reason = cp.Reason + " " + suffix
	}
	return denyCallText(cp)
}

// withholdSessionStateReply withholds a response when the session store could
// not be updated in enforce mode. tools/call and tasks/result use an isError
// tool result; all other methods use a JSON-RPC -32603 error.
func withholdSessionStateReply(id *jsonrpc.ID, useCallResult bool) *jsonrpc.Message {
	const text = "Blocked by afw (session-state): afw could not save the session state, so it withheld the tool output. Tell the user."
	if useCallResult {
		return callErrorResult(id, text)
	}
	return errorReply(id, codeInternal, text)
}

// withholdBlockedReply withholds a response under on_injected_output=block,
// naming only the rules that fired and nothing from the output.
func withholdBlockedReply(id *jsonrpc.ID, rules []string, useCallResult bool) *jsonrpc.Message {
	joined := strings.Join(rules, ", ")
	if joined == "" {
		joined = "output-blocked"
	}
	text := fmt.Sprintf("Blocked by afw (%s): the tool output triggered injection detection, so afw withheld it. Tell the user.", joined)
	if useCallResult {
		return callErrorResult(id, text)
	}
	return errorReply(id, codeInternal, text)
}
