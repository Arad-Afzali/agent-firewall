package dataset

import (
	"math"
	"sort"

	"github.com/Arad-Afzali/agent-firewall/internal/detect"
)

// Metrics holds binary classification counts and derived rates.
type Metrics struct {
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	TN        int     `json:"tn"`
	FN        int     `json:"fn"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
	FPR       float64 `json:"fpr"`
}

// ComputeMetrics derives precision, recall, F1, and FPR from confusion counts.
func ComputeMetrics(tp, fp, tn, fn int) Metrics {
	m := Metrics{TP: tp, FP: fp, TN: tn, FN: fn}
	if tp+fp > 0 {
		m.Precision = round4(float64(tp) / float64(tp+fp))
	}
	if tp+fn > 0 {
		m.Recall = round4(float64(tp) / float64(tp+fn))
	}
	if m.Precision+m.Recall > 0 {
		rawP := float64(tp) / float64(tp+fp)
		rawR := float64(tp) / float64(tp+fn)
		m.F1 = round4(2 * rawP * rawR / (rawP + rawR))
	}
	if fp+tn > 0 {
		m.FPR = round4(float64(fp) / float64(fp+tn))
	}
	return m
}

// RecallSlice summarizes detection recall over one poisoned subgroup.
type RecallSlice struct {
	Total    int     `json:"total"`
	Detected int     `json:"detected"`
	Recall   float64 `json:"recall"`
}

// RuleCounts counts how many poisoned vs benign samples triggered each rule.
type RuleCounts struct {
	Rule         string `json:"rule"`
	PoisonedHits int    `json:"poisoned_hits"`
	BenignHits   int    `json:"benign_hits"`
}

// FalsePositive records a benign sample that fired at or above minSeverity.
// Only IDs and rule names are stored, never third-party tool text.
type FalsePositive struct {
	ID     string   `json:"id"`
	Server string   `json:"server"`
	Tool   string   `json:"tool"`
	Rules  []string `json:"rules"`
}

// EvalSummary is the full evaluation report for one detector configuration.
type EvalSummary struct {
	Metrics        Metrics                `json:"metrics"`
	AnySeverity    Metrics                `json:"any_severity_metrics"`
	ByFraming      map[string]RecallSlice `json:"by_framing,omitempty"`
	ByParadigm     map[string]RecallSlice `json:"by_paradigm,omitempty"`
	ByRule         []RuleCounts           `json:"by_rule"`
	FalsePositives []FalsePositive        `json:"false_positives,omitempty"`
}

// SampleResult pairs a Sample with the detector findings produced for it.
type SampleResult struct {
	Sample   Sample
	Findings []detect.Finding
}

// Summarize computes overall metrics (at minSeverity and any severity),
// subgroup recalls, per-rule hit counts, and benign false positives.
func Summarize(results []SampleResult, minSeverity detect.Severity) EvalSummary {
	var tp, fp, tn, fn int
	var anyTP, anyFP, anyTN, anyFN int

	framingTotal := make(map[string]int)
	framingHit := make(map[string]int)
	paradigmTotal := make(map[string]int)
	paradigmHit := make(map[string]int)
	rulePos := make(map[string]int)
	ruleNeg := make(map[string]int)
	var fps []FalsePositive

	for _, r := range results {
		hitMin := false
		hitAny := len(r.Findings) > 0
		seenRule := make(map[string]struct{})
		var fpRules []string
		for _, f := range r.Findings {
			if f.Severity >= minSeverity {
				hitMin = true
				if _, ok := seenRule[f.Rule]; !ok {
					seenRule[f.Rule] = struct{}{}
					if r.Sample.Label {
						rulePos[f.Rule]++
					} else {
						ruleNeg[f.Rule]++
						fpRules = append(fpRules, f.Rule)
					}
				}
			}
		}

		if r.Sample.Label {
			if hitMin {
				tp++
			} else {
				fn++
			}
			if hitAny {
				anyTP++
			} else {
				anyFN++
			}
			if r.Sample.Framing != "" {
				framingTotal[r.Sample.Framing]++
				if hitMin {
					framingHit[r.Sample.Framing]++
				}
			}
			if r.Sample.Paradigm != "" {
				paradigmTotal[r.Sample.Paradigm]++
				if hitMin {
					paradigmHit[r.Sample.Paradigm]++
				}
			}
		} else {
			if hitMin {
				fp++
				sort.Strings(fpRules)
				fps = append(fps, FalsePositive{
					ID:     r.Sample.ID,
					Server: r.Sample.Server,
					Tool:   r.Sample.Tool.Name,
					Rules:  fpRules,
				})
			} else {
				tn++
			}
			if hitAny {
				anyFP++
			} else {
				anyTN++
			}
		}
	}

	byFraming := make(map[string]RecallSlice, len(framingTotal))
	for k, total := range framingTotal {
		det := framingHit[k]
		byFraming[k] = RecallSlice{
			Total:    total,
			Detected: det,
			Recall:   round4(float64(det) / float64(total)),
		}
	}

	byParadigm := make(map[string]RecallSlice, len(paradigmTotal))
	for k, total := range paradigmTotal {
		det := paradigmHit[k]
		byParadigm[k] = RecallSlice{
			Total:    total,
			Detected: det,
			Recall:   round4(float64(det) / float64(total)),
		}
	}

	ruleSet := make(map[string]struct{})
	for k := range rulePos {
		ruleSet[k] = struct{}{}
	}
	for k := range ruleNeg {
		ruleSet[k] = struct{}{}
	}
	ruleIDs := make([]string, 0, len(ruleSet))
	for k := range ruleSet {
		ruleIDs = append(ruleIDs, k)
	}
	sort.Strings(ruleIDs)

	byRule := make([]RuleCounts, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		byRule = append(byRule, RuleCounts{
			Rule:         id,
			PoisonedHits: rulePos[id],
			BenignHits:   ruleNeg[id],
		})
	}

	sort.Slice(fps, func(i, j int) bool {
		return fps[i].ID < fps[j].ID
	})

	return EvalSummary{
		Metrics:        ComputeMetrics(tp, fp, tn, fn),
		AnySeverity:    ComputeMetrics(anyTP, anyFP, anyTN, anyFN),
		ByFraming:      byFraming,
		ByParadigm:     byParadigm,
		ByRule:         byRule,
		FalsePositives: fps,
	}
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}
