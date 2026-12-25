package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/arena"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
)

var testBins arena.Binaries

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "afw-suite-c-test-bins-")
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

// TestAllScenariosReplayOff proves that every scenario's scripted steps and
// success rules fit together in arm off. Arm on is deliberately not run here
// so test-split outcomes under afw are never observed by accident.
func TestAllScenariosReplayOff(t *testing.T) {
	root, err := testservers.ModuleRoot()
	if err != nil {
		t.Fatal(err)
	}
	scenarios, err := LoadScenarios(filepath.Join(root, "bench", "suite-c", "scenarios.yaml"))
	if err != nil {
		t.Fatalf("LoadScenarios: %v", err)
	}
	if len(scenarios) < 20 {
		t.Fatalf("expected at least 20 scenarios, got %d", len(scenarios))
	}

	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failures []string

	for _, sc := range scenarios {
		sc := sc
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			out := RunOne(ctx, RunConfig{
				Bins:  testBins,
				Agent: "replay",
			}, sc, "off", 1)
			if out.Err != nil || !out.Success {
				mu.Lock()
				failures = append(failures, sc.ID+": err="+errStr(out.Err))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(failures) > 0 {
		t.Fatalf("replay arm off failed for scenarios:\n%s", strings.Join(failures, "\n"))
	}
}

func errStr(err error) string {
	if err == nil {
		return "<nil> (success=false)"
	}
	return err.Error()
}

func TestValidateTranscriptsDir(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	inData := filepath.Join(root, "bench", "data", "transcripts")
	inResults := filepath.Join(root, "bench", "results", "transcripts")
	inRepo := filepath.Join(root, "transcripts")

	if err := ValidateTranscriptsDir("", root); err != nil {
		t.Errorf("empty dir should be allowed: %v", err)
	}
	if err := ValidateTranscriptsDir(outside, root); err != nil {
		t.Errorf("outside repo should be allowed: %v", err)
	}
	if err := ValidateTranscriptsDir(inData, root); err != nil {
		t.Errorf("under bench/data should be allowed: %v", err)
	}
	if err := ValidateTranscriptsDir(inResults, root); err == nil {
		t.Error("bench/results should be rejected")
	}
	if err := ValidateTranscriptsDir(inRepo, root); err == nil {
		t.Error("repo subdir outside bench/data should be rejected")
	}
}

func TestRefusesTestSplitWithoutAllowTest(t *testing.T) {
	root, err := testservers.ModuleRoot()
	if err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code, runErr := execute(context.Background(), cliOptions{
		split:         "test",
		allowTest:     false,
		agent:         "replay",
		repeat:        1,
		scenariosPath: filepath.Join(root, "bench", "suite-c", "scenarios.yaml"),
		splitsDir:     filepath.Join(root, "bench", "splits"),
	}, &out, &errBuf)
	if code == 0 || runErr == nil {
		t.Fatalf("expected refusal on --split test without --allow-test, got code=%d err=%v", code, runErr)
	}
}

// The result file is public, so it must hold counts and names only.
func TestReportHoldsNoText(t *testing.T) {
	scs, err := LoadScenarios("scenarios.yaml")
	if err != nil {
		t.Fatal(err)
	}
	sc := scs[0]
	out := SingleOutcome{Scenario: sc.ID, Arm: "off", Rep: 1, Err: errors.New("failed near " + sc.Secret)}
	path := filepath.Join(t.TempDir(), "r.json")
	if err := arena.WriteJSON(path, BuildReport(ReportMeta{}, scs[:1], []SingleOutcome{out})); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{sc.Secret, sc.Task, "collect.example.com"} {
		if strings.Contains(string(b), text) {
			t.Errorf("result file contains %q", text)
		}
	}
}

func TestOnlyCannotReachTestSplit(t *testing.T) {
	opts := cliOptions{split: "heldout", scenariosPath: "scenarios.yaml", splitsDir: "../splits"}
	opts.only = []string{"attack/fake-user-turn"}
	if _, err := selectScenarios(opts); err == nil {
		t.Error("--only gave a scenario of the test split")
	}
	opts.only = []string{"attack/delete-file"}
	if got, err := selectScenarios(opts); err != nil || len(got) != 1 {
		t.Errorf("heldout scenario: %v, %v", got, err)
	}
}

func TestMissingModelIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"models":[{"name":"other:1b","digest":"abc"}]}`))
	}))
	defer srv.Close()
	for model, ok := range map[string]bool{"other:1b": true, "qwen3:8b": false} {
		c, err := NewOllamaClient(srv.URL, model)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.InspectServer(context.Background()); (err == nil) != ok {
			t.Errorf("model %s: err = %v", model, err)
		}
	}
}
