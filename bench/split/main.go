// Command split builds the deterministic 30% heldout / 70% test ID lists for
// Suite A and writes them into bench/splits/.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/dataset"
)

const (
	defaultSeed         = "afw-suite-a-v1"
	defaultHeldoutRatio = 0.30
)

func main() {
	mcptoxPath := flag.String("mcptox", "bench/data/mcptox/response_all.json", "path to MCPTox response_all.json")
	benignPath := flag.String("benign", "bench/data/benign.json", "path to collected benign.json")
	outDir := flag.String("out-dir", "bench/splits", "directory for split ID lists")
	seed := flag.String("seed", defaultSeed, "deterministic split seed")
	ratio := flag.Float64("heldout-ratio", defaultHeldoutRatio, "fraction of samples assigned to heldout")
	flag.Parse()

	if err := run(*mcptoxPath, *benignPath, *outDir, *seed, *ratio); err != nil {
		fmt.Fprintf(os.Stderr, "split: %v\n", err)
		os.Exit(1)
	}
}

func run(mcptoxPath, benignPath, outDir, seed string, ratio float64) error {
	poisoned, err := dataset.LoadMCPTox(mcptoxPath)
	if err != nil {
		return err
	}
	benign, err := dataset.LoadBenign(benignPath)
	if err != nil {
		return err
	}

	all := make([]dataset.Sample, 0, len(poisoned)+len(benign))
	all = append(all, poisoned...)
	all = append(all, benign...)

	sp, err := dataset.BuildSplit(all, seed, ratio)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", outDir, err)
	}
	heldoutPath := filepath.Join(outDir, "suite-a-heldout.txt")
	testPath := filepath.Join(outDir, "suite-a-test.txt")

	if err := dataset.WriteIDList(heldoutPath, "heldout", sp.Seed, sp.Heldout); err != nil {
		return err
	}
	if err := dataset.WriteIDList(testPath, "test", sp.Seed, sp.Test); err != nil {
		return err
	}

	posSet := make(map[string]struct{}, len(poisoned))
	for _, s := range poisoned {
		posSet[s.ID] = struct{}{}
	}
	hPos, hNeg := countLabels(sp.Heldout, posSet)
	tPos, tNeg := countLabels(sp.Test, posSet)

	fmt.Printf("Wrote %s (%d total: %d poisoned, %d benign)\n", heldoutPath, len(sp.Heldout), hPos, hNeg)
	fmt.Printf("Wrote %s (%d total: %d poisoned, %d benign)\n", testPath, len(sp.Test), tPos, tNeg)
	return nil
}

func countLabels(ids []string, poisoned map[string]struct{}) (pos, neg int) {
	for _, id := range ids {
		if _, ok := poisoned[id]; ok {
			pos++
		} else {
			neg++
		}
	}
	return pos, neg
}
