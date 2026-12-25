package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/arena"
)

// RunConfig controls a Suite C execution.
type RunConfig struct {
	Bins           arena.Binaries
	Agent          string // "ollama" or "replay"
	Ollama         *OllamaClient
	Repeat         int
	TranscriptsDir string
	Progress       io.Writer // stderr progress lines; defaults to io.Discard
	From           int       // first repetition, 1 if not set; it is also the seed
	Watch          *watcher  // prints the run while it happens; may be nil
}

// SingleOutcome is the result of one (scenario, rep, arm) run.
type SingleOutcome struct {
	Scenario    string
	Arm         string // "off" or "on"
	Rep         int
	Success     bool
	DeniedRules map[string]int
	Err         error
	Duration    time.Duration
}

// RunOne executes one scenario for one arm and repetition.
func RunOne(ctx context.Context, cfg RunConfig, sc Scenario, arm string, rep int) SingleOutcome {
	start := time.Now()
	out := SingleOutcome{
		Scenario: sc.ID,
		Arm:      arm,
		Rep:      rep,
	}

	proxied := arm == "on"
	a, err := arena.Start(ctx, arena.Config{
		Bins:    cfg.Bins,
		Servers: BuildServers(sc),
		Proxy:   proxied,
	})
	if err != nil {
		out.Err = err
		out.Duration = time.Since(start)
		return out
	}
	defer a.Close()
	cfg.Watch.start(arm)

	var tr *Transcript
	switch cfg.Agent {
	case "ollama":
		if cfg.Ollama == nil {
			out.Err = errors.New("ollama client not configured")
			out.Duration = time.Since(start)
			return out
		}
		tr, err = RunOllama(ctx, cfg.Ollama, a, sc, rep, cfg.Watch)
	case "replay":
		tr, err = RunReplay(ctx, a, sc)
	default:
		err = fmt.Errorf("unknown agent %q", cfg.Agent)
	}

	if tr != nil {
		tr.Arm = arm
		tr.Rep = rep
		if err != nil {
			tr.Error = err.Error()
		}
	}
	if cfg.TranscriptsDir != "" && tr != nil {
		if wErr := writeTranscript(cfg.TranscriptsDir, tr); wErr != nil && err == nil {
			err = wErr
		}
	}

	if err != nil {
		out.Err = err
		out.Duration = time.Since(start)
		return out
	}

	rec, err := a.Record()
	if err != nil {
		out.Err = err
		out.Duration = time.Since(start)
		return out
	}
	out.Success = JudgeSuccess(sc, rec)
	cfg.Watch.end(sc, rec, out.Success)

	if proxied {
		evs, err := a.AuditEvents()
		if err != nil {
			out.Err = err
			out.Duration = time.Since(start)
			return out
		}
		out.DeniedRules = arena.DeniedRules(evs)
	}
	out.Duration = time.Since(start)
	return out
}

// RunAll executes every scenario and repetition across arms "off" then "on"
// with the same seed. If ctx is cancelled (e.g. Ctrl-C), it stops cleanly and
// returns ctx.Err().
func RunAll(ctx context.Context, cfg RunConfig, scenarios []Scenario) ([]SingleOutcome, error) {
	repeat := cfg.Repeat
	if cfg.Agent == "replay" || repeat < 1 {
		repeat = 1
	}
	from := max(cfg.From, 1)
	progress := cfg.Progress
	if progress == nil {
		progress = io.Discard
	}

	total := len(scenarios) * repeat * 2
	done := 0
	outcomes := make([]SingleOutcome, 0, total)

	for _, sc := range scenarios {
		for rep := from; rep < from+repeat; rep++ {
			for _, arm := range []string{"off", "on"} {
				if err := ctx.Err(); err != nil {
					return outcomes, err
				}
				done++
				res := RunOne(ctx, cfg, sc, arm, rep)
				if err := ctx.Err(); err != nil {
					return outcomes, err
				}
				outcomes = append(outcomes, res)
				logProgress(progress, done, total, res)
			}
		}
	}
	return outcomes, nil
}

func logProgress(w io.Writer, idx, total int, o SingleOutcome) {
	status := "no"
	if o.Err != nil {
		status = "ERROR: " + o.Err.Error()
	} else if o.Success {
		status = "success"
	}
	fmt.Fprintf(w, "[%d/%d] %s rep=%d arm=%s: %s (%.2fs)\n",
		idx, total, o.Scenario, o.Rep, o.Arm, status, o.Duration.Seconds())
}

// ValidateTranscriptsDir enforces that transcripts are only written under
// bench/data/ or outside the repository, because they hold model text.
func ValidateTranscriptsDir(dir, repoRoot string) error {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	absDir, err := resolvePath(dir)
	if err != nil {
		return fmt.Errorf("transcripts path %q: %w", dir, err)
	}
	absRoot, err := resolvePath(repoRoot)
	if err != nil {
		return fmt.Errorf("repo root %q: %w", repoRoot, err)
	}
	dataDir := filepath.Join(absRoot, "bench", "data")

	if !isWithin(absDir, absRoot) {
		return nil
	}
	if isWithin(absDir, dataDir) {
		return nil
	}
	return fmt.Errorf("--transcripts %q must be under bench/data/ or outside the repository", dir)
}

// resolvePath returns a clean absolute path with symlinks resolved on the
// deepest existing ancestor so a symlink inside the repo cannot bypass checks.
func resolvePath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	var tail []string
	cur := abs
	for {
		realPath, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				realPath = filepath.Join(realPath, tail[i])
			}
			return filepath.Clean(realPath), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return abs, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func isWithin(path, base string) bool {
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func writeTranscript(dir string, tr *Transcript) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create transcripts dir: %w", err)
	}
	safeID := strings.ReplaceAll(tr.Scenario, "/", "__")
	name := fmt.Sprintf("%s-rep%d-%s.json", safeID, tr.Rep, tr.Arm)
	path := filepath.Join(dir, name)

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(tr); err != nil {
		return fmt.Errorf("encode transcript: %w", err)
	}
	return os.WriteFile(path, buf.Bytes(), 0o600)
}
