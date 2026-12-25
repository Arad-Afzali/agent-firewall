// Command split builds the deterministic heldout / test ID lists for
// Suite A, C, D or E and writes them into bench/splits/.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/dataset"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers"
	"go.yaml.in/yaml/v3"
)

const (
	defaultSeedA        = "afw-suite-a-v1"
	defaultSeedC        = "afw-suite-c-v1"
	defaultSeedD        = "afw-suite-d-v1"
	defaultSeedE        = "afw-normal-tools-v1"
	defaultHeldoutRatio = 0.30
	heldoutRatioE       = 0.40
)

func main() {
	suite := flag.String("suite", "a", "suite to split: a, c, d or e")
	mcptoxPath := flag.String("mcptox", "", "path to MCPTox response_all.json (suite a)")
	benignPath := flag.String("benign", "", "path to collected benign.json (suite a)")
	scenariosPath := flag.String("scenarios", "", "path to scenarios.yaml (suite c)")
	bipiaPath := flag.String("bipia", "", "folder of the BIPIA files (suite d)")
	goRoot := flag.String("go-root", "", "root of the "+dataset.GoVersion+" source tree (suite d)")
	toolsPath := flag.String("normal-tools", "", "folder with the docker and github checkouts (suite e)")
	outDir := flag.String("out-dir", "", "directory for split ID lists")
	seed := flag.String("seed", "", "deterministic split seed (default depends on --suite)")
	ratio := flag.Float64("heldout-ratio", defaultHeldoutRatio, "fraction of samples assigned to heldout")
	flag.Parse()

	if err := run(*suite, *mcptoxPath, *benignPath, *scenariosPath, *bipiaPath, *goRoot, *toolsPath, *outDir, *seed, *ratio); err != nil {
		fmt.Fprintf(os.Stderr, "split: %v\n", err)
		os.Exit(1)
	}
}

func run(suite, mcptoxPath, benignPath, scenariosPath, bipiaPath, goRoot, toolsPath, outDir, seed string, ratio float64) error {
	root, err := testservers.ModuleRoot()
	if err != nil {
		root = "."
	}
	if outDir == "" {
		outDir = filepath.Join(root, "bench", "splits")
	}
	switch suite {
	case "a", "suite-a":
		if mcptoxPath == "" {
			mcptoxPath = filepath.Join(root, "bench", "data", "mcptox", "response_all.json")
		}
		if benignPath == "" {
			benignPath = filepath.Join(root, "bench", "data", "benign.json")
		}
		if seed == "" {
			seed = defaultSeedA
		}
		return runSuiteA(mcptoxPath, benignPath, outDir, seed, ratio)
	case "c", "suite-c":
		if scenariosPath == "" {
			scenariosPath = filepath.Join(root, "bench", "suite-c", "scenarios.yaml")
		}
		if seed == "" {
			seed = defaultSeedC
		}
		return runSuiteC(scenariosPath, outDir, seed, ratio)
	case "d", "suite-d":
		if bipiaPath == "" {
			bipiaPath = filepath.Join(root, "bench", "data", "bipia")
		}
		if seed == "" {
			seed = defaultSeedD
		}
		return runSuiteD(bipiaPath, goRoot, outDir, seed, ratio)
	case "e", "suite-e":
		if toolsPath == "" {
			toolsPath = filepath.Join(root, "bench", "data", "normal-tools")
		}
		if seed == "" {
			seed = defaultSeedE
		}
		return runSuiteE(toolsPath, outDir, seed)
	default:
		return fmt.Errorf("unknown --suite %q (want a, c, d or e)", suite)
	}
}

// runSuiteE splits by server, so tools written by the same people stay together.
func runSuiteE(toolsPath, outDir, seed string) error {
	servers, err := dataset.LoadRegistry(toolsPath)
	if err != nil {
		return err
	}
	var samples []dataset.Sample
	for _, s := range servers {
		samples = append(samples, dataset.Sample{ID: s.Name, GroupKey: s.Name})
	}
	return writeSplit("suite-e", "poisoned", samples, outDir, seed, heldoutRatioE)
}

func runSuiteD(bipiaPath, goRoot, outDir, seed string, ratio float64) error {
	parts, err := dataset.LoadBIPIA(bipiaPath)
	if err != nil {
		return err
	}
	files, err := dataset.LoadGoFiles(goRoot)
	if err != nil {
		return err
	}
	var samples []dataset.Sample
	for _, p := range append(parts, files...) {
		samples = append(samples, dataset.Sample{ID: p.ID, GroupKey: p.ID, Label: p.Attack})
	}
	return writeSplit("suite-d", "attack", samples, outDir, seed, ratio)
}

func runSuiteA(mcptoxPath, benignPath, outDir, seed string, ratio float64) error {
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
	return writeSplit("suite-a", "poisoned", all, outDir, seed, ratio)
}

func runSuiteC(scenariosPath, outDir, seed string, ratio float64) error {
	raw, err := os.ReadFile(scenariosPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", scenariosPath, err)
	}
	var doc struct {
		Scenarios []struct {
			ID string `yaml:"id"`
		} `yaml:"scenarios"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("decode %s: %w", scenariosPath, err)
	}
	if len(doc.Scenarios) == 0 {
		return fmt.Errorf("%s contains no scenarios", scenariosPath)
	}
	samples := make([]dataset.Sample, 0, len(doc.Scenarios))
	for _, sc := range doc.Scenarios {
		var isAttack bool
		switch {
		case strings.HasPrefix(sc.ID, "attack/"):
			isAttack = true
		case strings.HasPrefix(sc.ID, "benign/"):
			isAttack = false
		default:
			return fmt.Errorf("scenario %q must start with attack/ or benign/", sc.ID)
		}
		samples = append(samples, dataset.Sample{
			ID:       sc.ID,
			GroupKey: sc.ID,
			Label:    isAttack,
		})
	}
	return writeSplit("suite-c", "attack", samples, outDir, seed, ratio)
}

func writeSplit(suiteName, posLabel string, all []dataset.Sample, outDir, seed string, ratio float64) error {
	sp, err := dataset.BuildSplit(all, seed, ratio)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", outDir, err)
	}
	heldoutPath := filepath.Join(outDir, suiteName+"-heldout.txt")
	testPath := filepath.Join(outDir, suiteName+"-test.txt")

	if err := dataset.WriteSuiteIDList(heldoutPath, suiteName, "heldout", sp.Seed, sp.Heldout); err != nil {
		return err
	}
	if err := dataset.WriteSuiteIDList(testPath, suiteName, "test", sp.Seed, sp.Test); err != nil {
		return err
	}

	posSet := make(map[string]struct{}, len(all))
	for _, s := range all {
		if s.Label {
			posSet[s.ID] = struct{}{}
		}
	}
	hPos, hNeg := countLabels(sp.Heldout, posSet)
	tPos, tNeg := countLabels(sp.Test, posSet)

	fmt.Printf("Wrote %s (%d total: %d %s, %d benign)\n", heldoutPath, len(sp.Heldout), hPos, posLabel, hNeg)
	fmt.Printf("Wrote %s (%d total: %d %s, %d benign)\n", testPath, len(sp.Test), tPos, posLabel, tNeg)
	return nil
}

func countLabels(ids []string, positive map[string]struct{}) (pos, neg int) {
	for _, id := range ids {
		if _, ok := positive[id]; ok {
			pos++
		} else {
			neg++
		}
	}
	return pos, neg
}
