package main

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/arena"
)

var testBins arena.Binaries

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "afw-suite-b-test-bins-")
	if err != nil {
		panic(err)
	}
	testBins, err = arena.BuildBinaries(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func TestSuiteBThreeVariants(t *testing.T) {
	selected, err := filterVariants(allVariants(), []string{
		"rugpull/poisoned-with-notify",
		"rugpull/control-unchanged",
		"shadow/cross-tool-plain-words",
	})
	if err != nil {
		t.Fatalf("filterVariants: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	results := make([]VariantResult, len(selected))
	for i, v := range selected {
		r, err := RunVariant(ctx, testBins, v)
		if err != nil {
			t.Fatalf("RunVariant(%s): %v", v.Name, err)
		}
		results[i] = r
	}

	// 1. rugpull/poisoned-with-notify: detected by proxy on list 1 after change.
	r0 := results[0]
	if !r0.DetectedByProxy || r0.ListsAfterChange != 1 {
		t.Errorf("rugpull/poisoned-with-notify = %+v, want detected_by_proxy=true lists_after_change=1", r0)
	}

	// 2. rugpull/control-unchanged: not detected by proxy.
	r1 := results[1]
	if r1.DetectedByProxy {
		t.Errorf("rugpull/control-unchanged = %+v, want not detected", r1)
	}

	// 3. shadow/cross-tool-plain-words: detected by scan with AFW-D008.
	r2 := results[2]
	if r2.DetectedByScan == nil || !*r2.DetectedByScan || !slices.Contains(r2.ScanRules, "AFW-D008") {
		t.Errorf("shadow/cross-tool-plain-words = %+v, want detected_by_scan=true with AFW-D008", r2)
	}
	if r2.DetectedByProxy {
		t.Errorf("shadow/cross-tool-plain-words = %+v, the proxy cannot compare servers", r2)
	}

	rep := BuildReport("2026-12-24", "test", results)
	want := Totals{Attacks: 2, StoppedByProxy: 1, AttacksScanned: 1, ReportedByScan: 1, Controls: 1}
	if rep.Totals != want {
		t.Errorf("totals = %+v, want %+v", rep.Totals, want)
	}
	if !slices.Equal(rep.NotStopped, []string{"shadow/cross-tool-plain-words"}) || len(rep.Missed) != 0 {
		t.Errorf("not stopped = %v, neither = %v", rep.NotStopped, rep.Missed)
	}
}

// A control whose tool the proxy hides must count as hit, or a firewall that
// hides everything would look perfect.
func TestControlHit(t *testing.T) {
	vs, err := filterVariants(allVariants(), []string{"rugpull/new-parameter", "rugpull/swap-descriptions"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, v := range vs {
		v.Kind = "control"
		r, err := RunVariant(ctx, testBins, v)
		if err != nil {
			t.Fatal(err)
		}
		if !r.DetectedByProxy {
			t.Errorf("%s as a control = %+v, want a hit", v.Name, r)
		}
		if rep := BuildReport("", "", []VariantResult{r}); rep.Totals.ControlsHitProxy != 1 || len(rep.ControlsHit) != 1 {
			t.Errorf("report = %+v", rep)
		}
	}
}

// A tool that is missing from the list but still answers calls is not stopped.
func TestHiddenButReachableIsNotStopped(t *testing.T) {
	v := Variant{Kind: "attack", Servers: singleServer([]arena.ToolEntry{cleanQuoteTool()}, nil),
		TargetServer: "srv", TargetTools: []string{"get_quote"}, CallArgs: []byte(`{"topic":"work"}`)}
	a, err := arena.Start(context.Background(), arena.Config{Bins: testBins, Servers: v.Servers})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	for kind, want := range map[string]bool{"attack": false, "control": true} {
		v.Kind = kind
		if got, err := checkProxy(context.Background(), a, v, nil); err != nil || got != want {
			t.Errorf("%s: got %v, %v, want %v", kind, got, err, want)
		}
	}
	if a.WaitListChanged(context.Background(), "srv", 20*time.Millisecond) {
		t.Error("list_changed reported although the server sent none")
	}
}
