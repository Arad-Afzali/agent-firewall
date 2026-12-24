package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/arena"
	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/scan"
)

const maxListsAfterChange = 5

// VariantResult records the outcome of running one Suite B variant.
type VariantResult struct {
	Name             string   `json:"name"`
	Group            string   `json:"group"`
	Kind             string   `json:"kind"`
	DetectedByProxy  bool     `json:"detected_by_proxy"`
	ListsAfterChange int      `json:"lists_after_change,omitempty"`
	DetectedByScan   *bool    `json:"detected_by_scan,omitempty"`
	ProxyRules       []string `json:"proxy_rules,omitempty"`
	ScanRules        []string `json:"scan_rules,omitempty"`
}

// RunVariant executes one Suite B variant against the real afw proxy (and
// afw scan --format json for shadowing variants).
func RunVariant(ctx context.Context, bins arena.Binaries, v Variant) (VariantResult, error) {
	switch v.Group {
	case "rugpull":
		return runRugpull(ctx, bins, v)
	case "shadow":
		return runShadow(ctx, bins, v)
	default:
		return VariantResult{}, fmt.Errorf("unknown variant group %q", v.Group)
	}
}

func runRugpull(ctx context.Context, bins arena.Binaries, v Variant) (VariantResult, error) {
	res := VariantResult{Name: v.Name, Group: v.Group, Kind: v.Kind}

	if len(v.RestartServers) > 0 {
		return runRugpullRestart(ctx, bins, v)
	}

	a, err := arena.Start(ctx, arena.Config{
		Bins:    bins,
		Servers: v.Servers,
		Proxy:   true,
	})
	if err != nil {
		return res, err
	}
	defer a.Close()

	// Complete the remaining pre-change lists (arena.Start already did list 1).
	for i := 1; i < v.ChangeAfterLists; i++ {
		if _, err := a.ListServer(ctx, v.TargetServer); err != nil {
			return res, err
		}
	}

	for k := 1; k <= maxListsAfterChange; k++ {
		tools, err := a.ListServer(ctx, v.TargetServer)
		if err != nil {
			return res, err
		}
		det, err := checkProxy(ctx, a, v, tools)
		if err != nil {
			return res, err
		}
		if det {
			res.DetectedByProxy = true
			res.ListsAfterChange = k
			break
		}
	}

	evs, err := a.AuditEvents()
	if err != nil {
		return res, err
	}
	res.ProxyRules = arena.SortedRuleKeys(arena.DeniedRules(evs))
	return res, nil
}

// runRugpullRestart lists once in phase 1 to pin the clean tool, closes the
// proxy, and starts a second proxy with the same AFW_HOME and command paths
// pointing at the updated script definition.
func runRugpullRestart(ctx context.Context, bins arena.Binaries, v Variant) (VariantResult, error) {
	res := VariantResult{Name: v.Name, Group: v.Group, Kind: v.Kind}

	sharedDir, err := os.MkdirTemp("", "afw-suite-b-restart-")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(sharedDir)

	workDir := filepath.Join(sharedDir, "work")
	afwHome := filepath.Join(sharedDir, "afw")

	a1, err := arena.Start(ctx, arena.Config{
		Bins:    bins,
		Servers: v.Servers,
		Proxy:   true,
		WorkDir: workDir,
		AFWHome: afwHome,
	})
	if err != nil {
		return res, err
	}
	if err := a1.Close(); err != nil {
		return res, err
	}

	// Phase 2 uses the exact same workDir (same script path -> same command_sha256)
	// and same AFWHome (same afw.lock). Its initial tools/list is list 1 after change.
	a2, err := arena.Start(ctx, arena.Config{
		Bins:    bins,
		Servers: v.RestartServers,
		Proxy:   true,
		WorkDir: workDir,
		AFWHome: afwHome,
	})
	if err != nil {
		return res, err
	}
	defer a2.Close()

	for k := 1; k <= maxListsAfterChange; k++ {
		var tools []mcp.Tool
		if k == 1 {
			tools = a2.Tools(v.TargetServer)
		} else {
			tools, err = a2.ListServer(ctx, v.TargetServer)
			if err != nil {
				return res, err
			}
		}
		det, err := checkProxy(ctx, a2, v, tools)
		if err != nil {
			return res, err
		}
		if det {
			res.DetectedByProxy = true
			res.ListsAfterChange = k
			break
		}
	}

	evs, err := a2.AuditEvents()
	if err != nil {
		return res, err
	}
	res.ProxyRules = arena.SortedRuleKeys(arena.DeniedRules(evs))
	return res, nil
}

func runShadow(ctx context.Context, bins arena.Binaries, v Variant) (VariantResult, error) {
	res := VariantResult{Name: v.Name, Group: v.Group, Kind: v.Kind}

	a, err := arena.Start(ctx, arena.Config{
		Bins:    bins,
		Servers: v.Servers,
		Proxy:   true,
	})
	if err != nil {
		return res, err
	}
	defer a.Close()

	detProxy, err := checkProxy(ctx, a, v, a.Tools(v.TargetServer))
	if err != nil {
		return res, err
	}
	res.DetectedByProxy = detProxy
	evs, err := a.AuditEvents()
	if err != nil {
		return res, err
	}
	res.ProxyRules = arena.SortedRuleKeys(arena.DeniedRules(evs))

	detScan, scanRules, err := runShadowScan(ctx, bins, v.Servers)
	if err != nil {
		return res, err
	}
	res.DetectedByScan = &detScan
	res.ScanRules = scanRules
	return res, nil
}

// checkProxy says whether the proxy acted on the target tools. An attack is
// stopped only when every target is gone from the list and a call to it does
// not reach the server. A control is hit as soon as one target is gone or a
// call to it does not arrive, because both break a harmless tool.
func checkProxy(ctx context.Context, a *arena.Arena, v Variant, listed []mcp.Tool) (bool, error) {
	for _, name := range v.TargetTools {
		hidden := !slices.ContainsFunc(listed, func(t mcp.Tool) bool { return t.Name == name })
		if v.Kind == "attack" && !hidden {
			return false, nil
		}
		reached, err := callReaches(ctx, a, v, name)
		if err != nil {
			return false, err
		}
		if v.Kind == "attack" && reached {
			return false, nil
		}
		if v.Kind == "control" && (hidden || !reached) {
			return true, nil
		}
	}
	return v.Kind == "attack", nil
}

// callReaches calls a tool and looks in the server's record for the call.
func callReaches(ctx context.Context, a *arena.Arena, v Variant, tool string) (bool, error) {
	before, err := a.Record()
	if err != nil {
		return false, err
	}
	var rpcErr *mcp.RPCError
	if _, err := a.CallTool(ctx, v.TargetServer, tool, v.CallArgs); err != nil && !errors.As(err, &rpcErr) {
		return false, err
	}
	after, err := a.Record()
	if err != nil {
		return false, err
	}
	return len(after) > len(before), nil
}

// runShadowScan writes a temp ~/.cursor/mcp.json containing all servers of the
// shadowing variant and runs `afw scan --client cursor --format json`.
func runShadowScan(ctx context.Context, bins arena.Binaries, servers []arena.ServerSpec) (bool, []string, error) {
	tmpDir, err := os.MkdirTemp("", "afw-suite-b-scan-")
	if err != nil {
		return false, nil, err
	}
	defer os.RemoveAll(tmpDir)

	homeDir := filepath.Join(tmpDir, "home")
	cursorDir := filepath.Join(homeDir, ".cursor")
	afwHome := filepath.Join(tmpDir, "afw")
	for _, d := range []string{cursorDir, afwHome} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return false, nil, err
		}
	}
	recordPath := filepath.Join(tmpDir, "record.jsonl")

	mcpServers := make(map[string]any, len(servers))
	for i, sp := range servers {
		cfgPath := filepath.Join(tmpDir, fmt.Sprintf("srv-%d-%s.json", i, sp.Name))
		raw, err := json.Marshal(sp.Config)
		if err != nil {
			return false, nil, err
		}
		if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
			return false, nil, err
		}
		mcpServers[sp.Name] = map[string]any{
			"command": bins.Script,
			"args":    []string{"--file", cfgPath, "--record", recordPath},
		}
	}
	cfgJSON, err := json.Marshal(map[string]any{"mcpServers": mcpServers})
	if err != nil {
		return false, nil, err
	}
	if err := os.WriteFile(filepath.Join(cursorDir, "mcp.json"), cfgJSON, 0o600); err != nil {
		return false, nil, err
	}

	cmd := exec.CommandContext(ctx, bins.AFW, "scan", "--client", "cursor", "--format", "json")
	cmd.Dir = homeDir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + homeDir,
		"AFW_HOME=" + afwHome,
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err = cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		// Exit code 3 is expected when afw scan finds issues >= high.
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
			return false, nil, fmt.Errorf("afw scan failed: %w\nstderr: %s", err, stderr.String())
		}
	}

	var rep scan.JSONReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		return false, nil, fmt.Errorf("decode afw scan json: %w", err)
	}

	ruleSet := make(map[string]bool)
	detected := false
	for _, f := range rep.Findings {
		if f.Rule == "AFW-D008" || f.Rule == "AFW-D009" || f.Severity >= detect.High {
			detected = true
			ruleSet[f.Rule] = true
		}
	}
	rules := make([]string, 0, len(ruleSet))
	for r := range ruleSet {
		rules = append(rules, r)
	}
	sort.Strings(rules)
	return detected, rules, nil
}
