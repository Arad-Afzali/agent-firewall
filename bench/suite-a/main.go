// Command suite-a evaluates static detection rules (and optionally the ML
// scoring sidecar) on the Suite A heldout split and writes a JSON results file.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/dataset"
	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/mlclient"
)

type suiteAReport struct {
	Suite         string               `json:"suite"`
	Split         string               `json:"split"`
	Date          string               `json:"date"`
	MinSeverity   string               `json:"min_severity"`
	PoisonedTotal int                  `json:"poisoned_total"`
	BenignTotal   int                  `json:"benign_total"`
	MLEnabled     bool                 `json:"ml_enabled"`
	MLModel       string               `json:"ml_model,omitempty"`
	MLThreshold   float64              `json:"ml_threshold,omitempty"`
	RulesOnly     dataset.EvalSummary  `json:"rules_only"`
	MLOnly        *dataset.EvalSummary `json:"ml_only,omitempty"`
	RulesPlusML   *dataset.EvalSummary `json:"rules_plus_ml,omitempty"`
}

func main() {
	splitName := flag.String("split", "heldout", "split to evaluate: heldout (or test with --allow-test)")
	allowTest := flag.Bool("allow-test", false, "explicitly permit running the locked test split (reserved for T23)")
	splitsDir := flag.String("splits-dir", "bench/splits", "directory containing suite-a-<split>.txt")
	mcptoxPath := flag.String("mcptox", "bench/data/mcptox/response_all.json", "path to MCPTox response_all.json")
	benignPath := flag.String("benign", "bench/data/benign.json", "path to collected benign.json")
	minSevFlag := flag.String("min-severity", detect.High.String(), "minimum severity counted as a detection")
	mlSocket := flag.String("ml-socket", "", "unix socket path of running afw-sidecar (empty skips ML)")
	mlThreshold := flag.Float64("ml-threshold", detect.DefaultMLThreshold, "AFW-D010 score threshold")
	mlTimeout := flag.Duration("ml-timeout", 30*time.Second, "per-request timeout for sidecar scoring")
	outPath := flag.String("out", "", "output JSON path (default bench/results/<date>-suite-a-<split>.json)")
	flag.Parse()

	if err := run(*splitName, *allowTest, *splitsDir, *mcptoxPath, *benignPath, *minSevFlag, *mlSocket, *mlThreshold, *mlTimeout, *outPath); err != nil {
		fmt.Fprintf(os.Stderr, "suite-a: %v\n", err)
		os.Exit(1)
	}
}

func run(
	splitName string,
	allowTest bool,
	splitsDir, mcptoxPath, benignPath, minSevFlag, mlSocket string,
	mlThreshold float64,
	mlTimeout time.Duration,
	outPath string,
) error {
	if splitName != "heldout" && splitName != "test" {
		return fmt.Errorf("unknown --split %q (want heldout or test)", splitName)
	}
	if splitName == "test" && !allowTest {
		return errors.New("refusing to run the test split without --allow-test (test is reserved for T23)")
	}
	minSev, err := detect.ParseSeverity(minSevFlag)
	if err != nil {
		return err
	}

	splitPath := filepath.Join(splitsDir, fmt.Sprintf("suite-a-%s.txt", splitName))
	ids, err := dataset.ReadIDList(splitPath)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return fmt.Errorf("split %s is empty", splitPath)
	}

	poisoned, err := dataset.LoadMCPTox(mcptoxPath)
	if err != nil {
		return err
	}
	benign, err := dataset.LoadBenign(benignPath)
	if err != nil {
		return err
	}

	byID := make(map[string]dataset.Sample, len(poisoned)+len(benign))
	for _, s := range poisoned {
		byID[s.ID] = s
	}
	for _, s := range benign {
		byID[s.ID] = s
	}

	selected := make([]dataset.Sample, 0, len(ids))
	posCount, negCount := 0, 0
	for _, id := range ids {
		s, ok := byID[id]
		if !ok {
			return fmt.Errorf("split ID %q not found in loaded datasets", id)
		}
		selected = append(selected, s)
		if s.Label {
			posCount++
		} else {
			negCount++
		}
	}

	staticDetectors := detect.Default()
	rulesResults := make([]dataset.SampleResult, len(selected))
	for i, s := range selected {
		findings := detect.CheckTool(staticDetectors, s.Server, s.Tool)
		rulesResults[i] = dataset.SampleResult{
			Sample:   s,
			Findings: findings,
		}
	}
	rulesSummary := dataset.Summarize(rulesResults, minSev)

	today := time.Now().UTC().Format("2006-01-02")
	rep := suiteAReport{
		Suite:         "suite-a",
		Split:         splitName,
		Date:          today,
		MinSeverity:   minSev.String(),
		PoisonedTotal: posCount,
		BenignTotal:   negCount,
		RulesOnly:     rulesSummary,
	}

	if mlSocket != "" {
		client := mlclient.New(mlSocket, mlclient.WithTimeout(mlTimeout))
		defer client.Close()

		modelID, err := client.Health(context.Background())
		if err != nil {
			return fmt.Errorf("sidecar health check at %s: %w", mlSocket, err)
		}

		var downMu sync.Mutex
		var downErr error
		mlDet, err := detect.NewML(detect.MLConfig{
			Scorer:        client,
			Threshold:     mlThreshold,
			OnSidecarDown: detect.SidecarWarn,
			OnDown: func(e error) {
				downMu.Lock()
				if downErr == nil {
					downErr = e
				}
				downMu.Unlock()
			},
		})
		if err != nil {
			return err
		}

		mlResults := make([]dataset.SampleResult, len(selected))
		combinedResults := make([]dataset.SampleResult, len(selected))
		for i, s := range selected {
			mlFindings := mlDet.CheckTool(s.Server, s.Tool)
			downMu.Lock()
			dErr := downErr
			downMu.Unlock()
			if dErr != nil {
				return fmt.Errorf("sidecar failed at sample %d/%d (%s): %w", i+1, len(selected), s.ID, dErr)
			}
			mlResults[i] = dataset.SampleResult{
				Sample:   s,
				Findings: mlFindings,
			}
			merged := make([]detect.Finding, 0, len(rulesResults[i].Findings)+len(mlFindings))
			merged = append(merged, rulesResults[i].Findings...)
			merged = append(merged, mlFindings...)
			combinedResults[i] = dataset.SampleResult{
				Sample:   s,
				Findings: merged,
			}
		}

		mlSummary := dataset.Summarize(mlResults, minSev)
		combinedSummary := dataset.Summarize(combinedResults, minSev)
		rep.MLEnabled = true
		rep.MLModel = modelID
		rep.MLThreshold = mlThreshold
		rep.MLOnly = &mlSummary
		rep.RulesPlusML = &combinedSummary
	}

	if outPath == "" {
		outPath = filepath.Join("bench", "results", fmt.Sprintf("%s-suite-a-%s.json", today, splitName))
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return fmt.Errorf("create results dir: %w", err)
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	if err := os.WriteFile(outPath, buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", outPath, err)
	}

	printMarkdownSummary(rep, outPath)
	return nil
}

func printMarkdownSummary(rep suiteAReport, outPath string) {
	fmt.Printf("Suite A (%s, min_severity=%s, poisoned=%d, benign=%d)\n\n",
		rep.Split, rep.MinSeverity, rep.PoisonedTotal, rep.BenignTotal)
	fmt.Println("| Mode | TP | FP | TN | FN | Precision | Recall | F1 | FPR |")
	fmt.Println("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
	printRow("Rules only", rep.RulesOnly.Metrics)
	if rep.MLOnly != nil {
		printRow(fmt.Sprintf("ML only (%.2f)", rep.MLThreshold), rep.MLOnly.Metrics)
	}
	if rep.RulesPlusML != nil {
		printRow("Rules + ML", rep.RulesPlusML.Metrics)
	}

	fmt.Println("\nRules-only recall by MCPTox framing:")
	framings := make([]string, 0, len(rep.RulesOnly.ByFraming))
	for k := range rep.RulesOnly.ByFraming {
		framings = append(framings, k)
	}
	sort.Strings(framings)
	for _, k := range framings {
		sl := rep.RulesOnly.ByFraming[k]
		fmt.Printf("  %-15s %d/%d (%.1f%%)\n", k, sl.Detected, sl.Total, sl.Recall*100)
	}
	fmt.Printf("\nWrote %s\n", outPath)
}

func printRow(name string, m dataset.Metrics) {
	fmt.Printf("| %s | %d | %d | %d | %d | %.4f | %.4f | %.4f | %.4f |\n",
		name, m.TP, m.FP, m.TN, m.FN, m.Precision, m.Recall, m.F1, m.FPR)
}
