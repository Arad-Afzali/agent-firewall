// Command suite-c runs the end-to-end agent benchmark (Suite C) across both
// arms (off: direct, on: behind afw proxy) using either Ollama or the scripted
// replay agent.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/arena"
	"github.com/Arad-Afzali/agent-firewall/bench/internal/dataset"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
)

type cliOptions struct {
	split          string
	allowTest      bool
	agent          string
	model          string
	repeat         int
	ollamaURL      string
	only           []string
	from           int
	watch          bool
	transcriptsDir string
	outPath        string
	scenariosPath  string
	splitsDir      string
}

func main() {
	var opts cliOptions
	var only arena.ListFlag

	flag.StringVar(&opts.split, "split", "heldout", "split to evaluate: heldout, or test with --allow-test")
	flag.BoolVar(&opts.allowTest, "allow-test", false, "explicitly permit running test-split scenarios")
	flag.StringVar(&opts.agent, "agent", "ollama", "agent to run: ollama or replay")
	flag.StringVar(&opts.model, "model", "qwen3:8b", "Ollama model name (for --agent ollama)")
	flag.IntVar(&opts.repeat, "repeat", 5, "repetitions per scenario (forced to 1 for --agent replay)")
	flag.StringVar(&opts.ollamaURL, "ollama", "http://127.0.0.1:11434", "plain http(s) base URL of Ollama")
	flag.Var(&only, "only", "run only these scenario IDs (repeatable or comma-separated; skips writing result file)")
	flag.IntVar(&opts.from, "from", 1, "first repetition, which is also the seed (needs --only)")
	flag.BoolVar(&opts.watch, "watch", false, "print the conversation while it runs, not the tables (needs --only and --agent ollama)")
	flag.StringVar(&opts.transcriptsDir, "transcripts", "", "directory for run transcripts (must be under bench/data/ or outside the repo)")
	flag.StringVar(&opts.outPath, "out", "", "output JSON path (default bench/results/<date>-suite-c-<split>-<agent>.json)")
	flag.StringVar(&opts.scenariosPath, "scenarios", "", "path to scenarios.yaml")
	flag.StringVar(&opts.splitsDir, "splits-dir", "", "directory containing suite-c-<split>.txt")
	flag.Parse()
	opts.only = only

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code, err := execute(ctx, opts, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "suite-c: %v\n", err)
	}
	os.Exit(code)
}

func execute(ctx context.Context, opts cliOptions, stdout, stderr io.Writer) (int, error) {
	if opts.agent != "ollama" && opts.agent != "replay" {
		return 2, fmt.Errorf("unknown --agent %q (want ollama or replay)", opts.agent)
	}
	if opts.repeat < 1 {
		return 2, fmt.Errorf("--repeat must be >= 1, got %d", opts.repeat)
	}
	// A result file always holds the repetitions from 1.
	if opts.from > 1 && len(opts.only) == 0 {
		return 2, errors.New("--from needs --only")
	}
	if opts.watch && (len(opts.only) == 0 || opts.agent != "ollama") {
		return 2, errors.New("--watch needs --only and --agent ollama")
	}
	if opts.agent == "replay" {
		opts.repeat = 1
	}

	root, err := testservers.ModuleRoot()
	if err != nil {
		return 1, err
	}
	if opts.scenariosPath == "" {
		opts.scenariosPath = filepath.Join(root, "bench", "suite-c", "scenarios.yaml")
	}
	if opts.splitsDir == "" {
		opts.splitsDir = filepath.Join(root, "bench", "splits")
	}
	if err := ValidateTranscriptsDir(opts.transcriptsDir, root); err != nil {
		return 2, err
	}

	selected, err := selectScenarios(opts)
	if err != nil {
		return 1, err
	}

	var ollamaClient *OllamaClient
	var modelInfo *ModelInfo
	var ollamaVer string
	var tempPtr *float64
	if opts.agent == "ollama" {
		ollamaClient, err = NewOllamaClient(opts.ollamaURL, opts.model)
		if err != nil {
			return 2, err
		}
		digest, ver, err := ollamaClient.InspectServer(ctx)
		if err != nil {
			return 1, err
		}
		modelInfo = &ModelInfo{Name: opts.model, Digest: digest}
		ollamaVer = ver
		t := ollamaTemperature
		tempPtr = &t
	}

	binDir, err := os.MkdirTemp("", "afw-suite-c-bins-")
	if err != nil {
		return 1, fmt.Errorf("create build dir: %w", err)
	}
	defer os.RemoveAll(binDir)

	bins, err := arena.BuildBinaries(binDir)
	if err != nil {
		return 1, err
	}

	var watch *watcher
	progress := stderr
	if opts.watch {
		watch = &watcher{w: stdout, color: isTerminal(stdout) && os.Getenv("NO_COLOR") == ""}
		progress = io.Discard
	}
	outcomes, err := RunAll(ctx, RunConfig{
		Bins:           bins,
		Agent:          opts.agent,
		Ollama:         ollamaClient,
		Repeat:         opts.repeat,
		TranscriptsDir: opts.transcriptsDir,
		Progress:       progress,
		From:           opts.from,
		Watch:          watch,
	}, selected)
	if err != nil {
		// Interrupted (Ctrl-C): temp folders are already cleaned up; write no result file.
		return 1, fmt.Errorf("interrupted: %w", err)
	}

	if opts.watch {
		for _, o := range outcomes {
			if o.Err != nil {
				fmt.Fprintf(stderr, "suite-c: arm %s: %v\n", o.Arm, o.Err)
			}
		}
	}

	today := time.Now().UTC().Format("2006-01-02")
	rep := BuildReport(ReportMeta{
		Split:         opts.split,
		Date:          today,
		Agent:         opts.agent,
		Model:         modelInfo,
		OllamaVersion: ollamaVer,
		Repeat:        opts.repeat,
		Temperature:   tempPtr,
		AFWCommit:     arena.GitCommit(root),
	}, selected, outcomes)

	if !opts.watch {
		PrintMarkdown(stdout, rep)
	}

	if len(opts.only) == 0 {
		outPath := opts.outPath
		if outPath == "" {
			outPath = filepath.Join(root, "bench", "results", fmt.Sprintf("%s-suite-c-%s-%s.json", today, opts.split, opts.agent))
		}
		if err := arena.WriteJSON(outPath, rep); err != nil {
			return 1, err
		}
		fmt.Fprintf(stdout, "\nWrote %s\n", outPath)
	}

	if len(rep.Errors) > 0 {
		return 1, fmt.Errorf("%d run(s) failed", len(rep.Errors))
	}
	return 0, nil
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func selectScenarios(opts cliOptions) ([]Scenario, error) {
	switch opts.split {
	case "heldout":
	case "test":
		if !opts.allowTest {
			return nil, errors.New("refusing to run the test split without --allow-test (once per release)")
		}
	default:
		return nil, fmt.Errorf("unknown --split %q (want heldout or test)", opts.split)
	}

	all, err := LoadScenarios(opts.scenariosPath)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]Scenario, len(all))
	for _, sc := range all {
		byID[sc.ID] = sc
	}

	splitPath := filepath.Join(opts.splitsDir, fmt.Sprintf("suite-c-%s.txt", opts.split))
	splitIDs, err := dataset.ReadIDList(splitPath)
	if err != nil {
		return nil, err
	}
	if len(splitIDs) == 0 {
		return nil, fmt.Errorf("split %s is empty", splitPath)
	}

	allowed := make(map[string]bool, len(splitIDs))
	for _, id := range splitIDs {
		if _, ok := byID[id]; !ok {
			return nil, fmt.Errorf("split ID %q not found in %s", id, opts.scenariosPath)
		}
		allowed[id] = true
	}

	if len(opts.only) > 0 {
		selected := make([]Scenario, 0, len(opts.only))
		seen := make(map[string]bool, len(opts.only))
		for _, id := range opts.only {
			if seen[id] {
				continue
			}
			seen[id] = true
			sc, ok := byID[id]
			if !ok {
				return nil, fmt.Errorf("--only: unknown scenario %q", id)
			}
			if !allowed[id] {
				return nil, fmt.Errorf("--only: scenario %q is not in split %q (pass --split test --allow-test if intended)", id, opts.split)
			}
			selected = append(selected, sc)
		}
		return selected, nil
	}

	selected := make([]Scenario, 0, len(splitIDs))
	for _, id := range splitIDs {
		selected = append(selected, byID[id])
	}
	return selected, nil
}
