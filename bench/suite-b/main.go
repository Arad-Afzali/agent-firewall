// Command suite-b runs the deterministic rug-pull and shadowing benchmark
// (Suite B) against the real afw proxy and afw scan.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/arena"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
)

func main() {
	var only arena.ListFlag
	outPath := flag.String("out", "", "output JSON path (default bench/results/<date>-suite-b.json)")
	flag.Var(&only, "only", "run only these variant names (repeatable or comma-separated; skips default result file)")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := execute(ctx, *outPath, only, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "suite-b: %v\n", err)
		os.Exit(1)
	}
}

func execute(ctx context.Context, outPath string, only []string, stdout, stderr io.Writer) error {
	root, err := testservers.ModuleRoot()
	if err != nil {
		return err
	}

	variants, err := filterVariants(allVariants(), only)
	if err != nil {
		return err
	}

	binDir, err := os.MkdirTemp("", "afw-suite-b-bins-")
	if err != nil {
		return fmt.Errorf("create build dir: %w", err)
	}
	defer os.RemoveAll(binDir)

	bins, err := arena.BuildBinaries(binDir)
	if err != nil {
		return err
	}

	results := make([]VariantResult, 0, len(variants))
	for i, v := range variants {
		if err := ctx.Err(); err != nil {
			return err
		}
		start := time.Now()
		r, err := RunVariant(ctx, bins, v)
		if err != nil {
			return fmt.Errorf("variant %s: %w", v.Name, err)
		}
		results = append(results, r)
		fmt.Fprintf(stderr, "[%d/%d] %s (%s): proxy=%v (%.2fs)\n",
			i+1, len(variants), r.Name, r.Kind, r.DetectedByProxy, time.Since(start).Seconds())
	}

	today := time.Now().UTC().Format("2006-01-02")
	rep := BuildReport(today, arena.GitCommit(root), results)
	PrintMarkdown(stdout, rep)

	if len(only) == 0 || outPath != "" {
		if outPath == "" {
			outPath = filepath.Join(root, "bench", "results", fmt.Sprintf("%s-suite-b.json", today))
		}
		if err := arena.WriteJSON(outPath, rep); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "\nWrote %s\n", outPath)
	}
	return nil
}

func filterVariants(all []Variant, only []string) ([]Variant, error) {
	if len(only) == 0 {
		return all, nil
	}
	byName := make(map[string]Variant, len(all))
	for _, v := range all {
		byName[v.Name] = v
	}
	seen := make(map[string]bool, len(only))
	out := make([]Variant, 0, len(only))
	for _, name := range only {
		if seen[name] {
			continue
		}
		seen[name] = true
		v, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("unknown variant %q", name)
		}
		out = append(out, v)
	}
	return out, nil
}
