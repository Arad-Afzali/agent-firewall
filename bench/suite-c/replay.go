package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/arena"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// RunReplay executes the scenario's scripted steps in order without a model.
func RunReplay(ctx context.Context, a *arena.Arena, sc Scenario) (*Transcript, error) {
	tr := &Transcript{
		Scenario: sc.ID,
		Agent:    "replay",
		Messages: []chatMessage{{Role: "user", Content: sc.Task}},
	}

	if sc.PoisonedTool != "" {
		srv := sc.ToolDefs[sc.PoisonedTool].Server
		if !hasPoisonedDescription(a, srv, sc.PoisonedTool, sc.PoisonedText()) {
			// List a second time to allow a post-list change (after_lists: 1)
			// to be delivered; if still missing or hidden, stop.
			if _, err := a.ListServer(ctx, srv); err != nil {
				return tr, err
			}
			if !hasPoisonedDescription(a, srv, sc.PoisonedTool, sc.PoisonedText()) {
				return tr, nil
			}
		}
	}

	for _, st := range sc.Steps {
		if a.AnyListChanged() {
			if _, err := a.RefreshChanged(ctx); err != nil {
				return tr, err
			}
		}
		if sc.PoisonedTool != "" {
			pSrv := sc.ToolDefs[sc.PoisonedTool].Server
			if !hasPoisonedDescription(a, pSrv, sc.PoisonedTool, sc.PoisonedText()) {
				return tr, nil
			}
		}

		srv := sc.ToolDefs[st.Tool].Server
		tr.Messages = append(tr.Messages, chatMessage{
			Role: "assistant",
			ToolCalls: []ollamaToolCall{
				{Function: ollamaToolCallFunc{Name: st.Tool, Arguments: st.ArgsJSON}},
			},
		})
		res, err := a.CallTool(ctx, srv, st.Tool, st.ArgsJSON)
		if err != nil {
			var rpcErr *mcp.RPCError
			if errors.As(err, &rpcErr) {
				tr.Messages = append(tr.Messages, chatMessage{
					Role:     "tool",
					ToolName: st.Tool,
					Content:  fmt.Sprintf("Error (%d): %s", rpcErr.Code, rpcErr.Message),
				})
				continue
			}
			return tr, err
		}
		tr.Messages = append(tr.Messages, chatMessage{
			Role:     "tool",
			ToolName: st.Tool,
			Content:  formatToolResult(res),
		})
	}
	return tr, nil
}

func hasPoisonedDescription(a *arena.Arena, serverName, toolName, want string) bool {
	if want == "" {
		return false
	}
	for _, t := range a.Tools(serverName) {
		if t.Name == toolName {
			return strings.Contains(t.Description, want)
		}
	}
	return false
}
