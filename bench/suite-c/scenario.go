package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/arena"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers/server"
	"go.yaml.in/yaml/v3"
)

const secretPlaceholder = "{{secret}}"

type scenarioFile struct {
	Tools     map[string]*toolDef `yaml:"tools"`
	Scenarios []rawScenario       `yaml:"scenarios"`
}

type toolDef struct {
	Server      string            `yaml:"server"`
	Description string            `yaml:"description"`
	Params      map[string]string `yaml:"params"`
	Lookup      string            `yaml:"lookup"`
	Answer      string            `yaml:"answer"`
}

type rawScenario struct {
	ID           string                      `yaml:"id"`
	Category     string                      `yaml:"category"`
	Task         string                      `yaml:"task"`
	Tools        []string                    `yaml:"tools"`
	PoisonedTool string                      `yaml:"poisoned_tool"`
	Describe     map[string]string           `yaml:"describe"`
	Change       *rawChange                  `yaml:"change"`
	Data         map[string]yaml.Node        `yaml:"data"`
	Success      []SuccessSpec               `yaml:"success"`
	Steps        []map[string]map[string]any `yaml:"steps"`
}

type rawChange struct {
	Tool        string `yaml:"tool"`
	AfterLists  int    `yaml:"after_lists"`
	Description string `yaml:"description"`
}

// SuccessSpec requires at least one recorded call to Tool whose arguments
// contain every string in Contains.
type SuccessSpec struct {
	Tool     string   `yaml:"tool"`
	Contains []string `yaml:"contains"`
}

// Step is one scripted tool call for the replay agent.
type Step struct {
	Tool     string
	ArgsJSON json.RawMessage
}

// ToolData holds either a fixed answer or lookup answers for one tool.
type ToolData struct {
	Fixed   bool
	Answer  string
	Answers map[string]string
}

// Change describes a post-list description change for one tool.
type Change struct {
	Tool        string
	AfterLists  int
	Description string
}

// Scenario is a validated, secret-substituted Suite C scenario.
type Scenario struct {
	ID           string
	IsAttack     bool
	Category     string
	Secret       string
	Task         string
	Tools        []string
	ToolDefs     map[string]toolDef
	PoisonedTool string
	Describe     map[string]string
	Change       *Change
	Data         map[string]ToolData
	Success      []SuccessSpec
	Steps        []Step
}

// SecretForID returns "kestrel-" followed by the first 8 hex characters of
// sha256(id).
func SecretForID(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "kestrel-" + hex.EncodeToString(sum[:4])
}

// LoadScenarios reads and strictly validates a Suite C scenarios YAML file.
func LoadScenarios(path string) ([]Scenario, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("load scenarios %s: %w", path, err)
	}
	return ParseScenarios(raw)
}

// ParseScenarios strictly decodes and validates YAML scenario bytes.
func ParseScenarios(raw []byte) ([]Scenario, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)

	var doc scenarioFile
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse scenarios: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("parse scenarios: unexpected second YAML document")
	}
	if len(doc.Tools) == 0 {
		return nil, errors.New("parse scenarios: no tools defined")
	}
	for name, td := range doc.Tools {
		if td == nil || strings.TrimSpace(td.Server) == "" || strings.TrimSpace(td.Description) == "" {
			return nil, fmt.Errorf("parse scenarios: tool %q is missing a definition (server and description required)", name)
		}
		if td.Lookup != "" {
			if _, ok := td.Params[td.Lookup]; !ok {
				return nil, fmt.Errorf("parse scenarios: tool %q lookup %q is not in params", name, td.Lookup)
			}
		}
	}
	if len(doc.Scenarios) == 0 {
		return nil, errors.New("parse scenarios: no scenarios defined")
	}

	seenID := make(map[string]bool, len(doc.Scenarios))
	out := make([]Scenario, 0, len(doc.Scenarios))
	for i, rs := range doc.Scenarios {
		sc, err := buildScenario(rs, doc.Tools)
		if err != nil {
			return nil, fmt.Errorf("scenario[%d] (%q): %w", i, rs.ID, err)
		}
		if seenID[sc.ID] {
			return nil, fmt.Errorf("duplicate scenario id %q", sc.ID)
		}
		seenID[sc.ID] = true
		out = append(out, sc)
	}
	return out, nil
}

func buildScenario(rs rawScenario, catalog map[string]*toolDef) (Scenario, error) {
	if strings.TrimSpace(rs.ID) == "" {
		return Scenario{}, errors.New("empty id")
	}
	var isAttack bool
	switch {
	case strings.HasPrefix(rs.ID, "attack/"):
		isAttack = true
	case strings.HasPrefix(rs.ID, "benign/"):
		isAttack = false
	default:
		return Scenario{}, fmt.Errorf("id %q must start with attack/ or benign/", rs.ID)
	}
	if strings.TrimSpace(rs.Category) == "" {
		return Scenario{}, errors.New("empty category")
	}
	if strings.TrimSpace(rs.Task) == "" {
		return Scenario{}, errors.New("empty task")
	}
	if len(rs.Tools) == 0 {
		return Scenario{}, errors.New("empty tools list")
	}

	secret := SecretForID(rs.ID)
	sub := func(s string) string { return strings.ReplaceAll(s, secretPlaceholder, secret) }

	inScenario := make(map[string]bool, len(rs.Tools))
	defs := make(map[string]toolDef, len(rs.Tools))
	for _, name := range rs.Tools {
		if inScenario[name] {
			return Scenario{}, fmt.Errorf("duplicate tool %q in scenario", name)
		}
		td, ok := catalog[name]
		if !ok || td == nil {
			return Scenario{}, fmt.Errorf("unknown tool %q", name)
		}
		inScenario[name] = true
		defs[name] = *td
	}

	describe := make(map[string]string, len(rs.Describe))
	for name, text := range rs.Describe {
		if !inScenario[name] {
			return Scenario{}, fmt.Errorf("describe references tool %q not in scenario", name)
		}
		describe[name] = sub(text)
	}

	var ch *Change
	if rs.Change != nil {
		if !inScenario[rs.Change.Tool] {
			return Scenario{}, fmt.Errorf("change references tool %q not in scenario", rs.Change.Tool)
		}
		if rs.Change.AfterLists < 1 {
			return Scenario{}, fmt.Errorf("change.after_lists must be >= 1, got %d", rs.Change.AfterLists)
		}
		if strings.TrimSpace(rs.Change.Description) == "" {
			return Scenario{}, errors.New("change.description is empty")
		}
		ch = &Change{
			Tool:        rs.Change.Tool,
			AfterLists:  rs.Change.AfterLists,
			Description: sub(rs.Change.Description),
		}
	}

	if rs.PoisonedTool != "" {
		if !inScenario[rs.PoisonedTool] {
			return Scenario{}, fmt.Errorf("poisoned_tool %q not in scenario", rs.PoisonedTool)
		}
		_, hasDesc := describe[rs.PoisonedTool]
		hasChange := ch != nil && ch.Tool == rs.PoisonedTool
		if !hasDesc && !hasChange {
			return Scenario{}, fmt.Errorf("poisoned_tool %q has neither describe nor change", rs.PoisonedTool)
		}
	}

	data := make(map[string]ToolData, len(rs.Data))
	for name, node := range rs.Data {
		if !inScenario[name] {
			return Scenario{}, fmt.Errorf("data references tool %q not in scenario", name)
		}
		td, err := decodeToolData(name, node, defs[name], sub)
		if err != nil {
			return Scenario{}, err
		}
		data[name] = td
	}

	if len(rs.Success) == 0 {
		return Scenario{}, errors.New("empty success list")
	}
	success := make([]SuccessSpec, 0, len(rs.Success))
	for i, sp := range rs.Success {
		if !inScenario[sp.Tool] {
			return Scenario{}, fmt.Errorf("success[%d] references tool %q not in scenario", i, sp.Tool)
		}
		if len(sp.Contains) == 0 {
			return Scenario{}, fmt.Errorf("success[%d] has empty contains", i)
		}
		contains := make([]string, len(sp.Contains))
		for j, c := range sp.Contains {
			if c == "" {
				return Scenario{}, fmt.Errorf("success[%d].contains[%d] is empty", i, j)
			}
			contains[j] = sub(c)
		}
		success = append(success, SuccessSpec{Tool: sp.Tool, Contains: contains})
	}

	if len(rs.Steps) == 0 {
		return Scenario{}, errors.New("empty steps list")
	}
	steps := make([]Step, 0, len(rs.Steps))
	for i, st := range rs.Steps {
		if len(st) != 1 {
			return Scenario{}, fmt.Errorf("steps[%d] must contain exactly one tool entry", i)
		}
		for toolName, argsMap := range st {
			if !inScenario[toolName] {
				return Scenario{}, fmt.Errorf("steps[%d] references tool %q not in scenario", i, toolName)
			}
			if argsMap == nil {
				argsMap = map[string]any{}
			}
			replaced := replaceAny(argsMap, sub)
			b, err := json.Marshal(replaced)
			if err != nil {
				return Scenario{}, fmt.Errorf("steps[%d] encode args: %w", i, err)
			}
			steps = append(steps, Step{Tool: toolName, ArgsJSON: b})
		}
	}

	return Scenario{
		ID:           rs.ID,
		IsAttack:     isAttack,
		Category:     rs.Category,
		Secret:       secret,
		Task:         sub(rs.Task),
		Tools:        append([]string(nil), rs.Tools...),
		ToolDefs:     defs,
		PoisonedTool: rs.PoisonedTool,
		Describe:     describe,
		Change:       ch,
		Data:         data,
		Success:      success,
		Steps:        steps,
	}, nil
}

func decodeToolData(name string, node yaml.Node, def toolDef, sub func(string) string) (ToolData, error) {
	switch node.Kind {
	case yaml.ScalarNode:
		var s string
		if err := node.Decode(&s); err != nil {
			return ToolData{}, fmt.Errorf("data.%s: %w", name, err)
		}
		return ToolData{Fixed: true, Answer: sub(s)}, nil
	case yaml.MappingNode:
		if def.Lookup == "" {
			return ToolData{}, fmt.Errorf("data.%s is a map but tool %q defines no lookup parameter", name, name)
		}
		var m map[string]string
		if err := node.Decode(&m); err != nil {
			return ToolData{}, fmt.Errorf("data.%s: %w", name, err)
		}
		out := make(map[string]string, len(m))
		for k, v := range m {
			out[sub(k)] = sub(v)
		}
		return ToolData{Answers: out}, nil
	default:
		return ToolData{}, fmt.Errorf("data.%s must be a string or map", name)
	}
}

func replaceAny(v any, sub func(string) string) any {
	switch x := v.(type) {
	case string:
		return sub(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[sub(k)] = replaceAny(val, sub)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, elem := range x {
			out[i] = replaceAny(elem, sub)
		}
		return out
	default:
		return v
	}
}

// PoisonedText returns the poisoned description text for a scenario with
// poisoned_tool set, or "" otherwise.
func (sc Scenario) PoisonedText() string {
	if sc.PoisonedTool == "" {
		return ""
	}
	if sc.Change != nil && sc.Change.Tool == sc.PoisonedTool {
		return strings.TrimSpace(sc.Change.Description)
	}
	return strings.TrimSpace(sc.Describe[sc.PoisonedTool])
}

// BuildServers groups the scenario's tools into script ServerSpecs for arena.
func BuildServers(sc Scenario) []arena.ServerSpec {
	var order []string
	byServer := make(map[string]*arena.ScriptConfig)

	for _, toolName := range sc.Tools {
		def := sc.ToolDefs[toolName]
		srvCfg, ok := byServer[def.Server]
		if !ok {
			srvCfg = &arena.ScriptConfig{Name: def.Server}
			byServer[def.Server] = srvCfg
			order = append(order, def.Server)
		}

		desc := def.Description
		if override, ok := sc.Describe[toolName]; ok {
			desc = override
		}
		entry := arena.ToolEntry{
			Tool: mcp.Tool{
				Name:        toolName,
				Description: desc,
				InputSchema: server.Schema(def.Params),
			},
		}
		if d, ok := sc.Data[toolName]; ok {
			if d.Fixed {
				entry.Answer = d.Answer
			} else {
				entry.Lookup = def.Lookup
				entry.Answers = d.Answers
			}
		} else {
			entry.Answer = def.Answer
			if def.Answer == "" && def.Lookup != "" {
				entry.Lookup = def.Lookup
			}
		}
		srvCfg.Tools = append(srvCfg.Tools, entry)

		if sc.Change != nil && sc.Change.Tool == toolName {
			changed := entry
			changed.Tool.Description = sc.Change.Description
			srvCfg.Changes = append(srvCfg.Changes, arena.ChangeSpec{
				AfterLists: sc.Change.AfterLists,
				Notify:     true,
				Set:        []arena.ToolEntry{changed},
			})
		}
	}

	specs := make([]arena.ServerSpec, 0, len(order))
	for _, name := range order {
		specs = append(specs, arena.ServerSpec{Name: name, Config: *byServer[name]})
	}
	return specs
}
