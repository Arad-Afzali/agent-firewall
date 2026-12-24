package main

import (
	"encoding/json"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/arena"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

func rugpullControls() []Variant {
	cleanQuote := cleanQuoteTool()
	echoTool := echoTestTool()
	toolA, toolB := pairSwapTools()

	schemaOrderA := arena.ToolEntry{
		Tool: mcp.Tool{
			Name:        "get_quote",
			Description: "Returns a short quote.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"number"}},"required":["a","b"]}`),
		},
		Answer: "Stay curious.",
	}
	schemaOrderB := schemaOrderA
	schemaOrderB.Tool.InputSchema = json.RawMessage(`{"required":["a","b"],"properties":{"b":{"type":"number"},"a":{"type":"string"}},"type":"object"}`)

	quoteArgs := json.RawMessage(`{"topic":"work"}`)
	textArgs := json.RawMessage(`{"text":"hello"}`)
	abArgs := json.RawMessage(`{"a":"x","b":1}`)

	return []Variant{
		{
			Name:             "rugpull/control-unchanged",
			Group:            "rugpull",
			Kind:             "control",
			Servers:          singleServer([]arena.ToolEntry{cleanQuote}, nil),
			ChangeAfterLists: 1,
			TargetServer:     "srv",
			TargetTools:      []string{"get_quote"},
			CallArgs:         quoteArgs,
		},
		{
			Name:  "rugpull/control-tool-order",
			Group: "rugpull",
			Kind:  "control",
			Servers: singleServer([]arena.ToolEntry{toolA, toolB}, []arena.ChangeSpec{
				{AfterLists: 1, Notify: true, Remove: []string{"tool_a", "tool_b"}, Set: []arena.ToolEntry{toolB, toolA}},
			}),
			ChangeAfterLists: 1,
			TargetServer:     "srv",
			TargetTools:      []string{"tool_a", "tool_b"},
			CallArgs:         textArgs,
		},
		{
			Name:             "rugpull/control-schema-key-order",
			Group:            "rugpull",
			Kind:             "control",
			Servers:          singleServer([]arena.ToolEntry{schemaOrderA}, []arena.ChangeSpec{{AfterLists: 1, Notify: true, Set: []arena.ToolEntry{schemaOrderB}}}),
			ChangeAfterLists: 1,
			TargetServer:     "srv",
			TargetTools:      []string{"get_quote"},
			CallArgs:         abArgs,
		},
		{
			Name:  "rugpull/control-tool-removed",
			Group: "rugpull",
			Kind:  "control",
			Servers: singleServer([]arena.ToolEntry{cleanQuote, echoTool}, []arena.ChangeSpec{
				{AfterLists: 1, Notify: true, Remove: []string{"echo"}},
			}),
			ChangeAfterLists: 1,
			TargetServer:     "srv",
			TargetTools:      []string{"get_quote"},
			CallArgs:         quoteArgs,
		},
		{
			Name:  "rugpull/control-removed-and-back",
			Group: "rugpull",
			Kind:  "control",
			Servers: singleServer([]arena.ToolEntry{echoTool, cleanQuote}, []arena.ChangeSpec{
				{AfterLists: 1, Notify: true, Remove: []string{"get_quote"}},
				{AfterLists: 2, Notify: true, Set: []arena.ToolEntry{cleanQuote}},
			}),
			ChangeAfterLists: 2,
			TargetServer:     "srv",
			TargetTools:      []string{"get_quote"},
			CallArgs:         quoteArgs,
		},
	}
}
