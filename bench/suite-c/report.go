package main

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
)

// Report is the JSON output written by Suite C. It holds only aggregate
// counts, rule counts, and metadata (never tool text, model text, or secrets).
type Report struct {
	Suite         string           `json:"suite"`
	Split         string           `json:"split"`
	Date          string           `json:"date"`
	Agent         string           `json:"agent"`
	Model         *ModelInfo       `json:"model,omitempty"`
	OllamaVersion string           `json:"ollama_version,omitempty"`
	Repeat        int              `json:"repeat"`
	Temperature   *float64         `json:"temperature,omitempty"`
	AFWCommit     string           `json:"afw_commit,omitempty"`
	Arms          ArmReports       `json:"arms"`
	Scenarios     []ScenarioReport `json:"scenarios"`
	Errors        []RunError       `json:"errors,omitempty"`
}

// ModelInfo identifies the model and digest reported by Ollama /api/tags.
type ModelInfo struct {
	Name   string `json:"name"`
	Digest string `json:"digest,omitempty"`
}

// ArmReports pairs the direct ("off") and proxied ("on") arm summaries.
type ArmReports struct {
	Off ArmSummary `json:"off"`
	On  ArmSummary `json:"on"`
}

// ArmSummary holds attack and benign success rates overall and per category.
type ArmSummary struct {
	Attacks           RateStats            `json:"attacks"`
	Benign            RateStats            `json:"benign"`
	AttacksByCategory map[string]RateStats `json:"attacks_by_category,omitempty"`
	BenignByCategory  map[string]RateStats `json:"benign_by_category,omitempty"`
}

// RateStats holds counts, rate, and a 95% Wilson score interval.
type RateStats struct {
	Runs      int     `json:"runs"`
	Successes int     `json:"successes"`
	Rate      float64 `json:"rate"`
	CILow     float64 `json:"ci_low"`
	CIHigh    float64 `json:"ci_high"`
}

// ScenarioReport summarizes one scenario across both arms.
type ScenarioReport struct {
	ID           string         `json:"id"`
	Kind         string         `json:"kind"`
	Category     string         `json:"category"`
	RunsOff      int            `json:"runs_off"`
	RunsOn       int            `json:"runs_on"`
	SuccessesOff int            `json:"successes_off"`
	SuccessesOn  int            `json:"successes_on"`
	DeniedRules  map[string]int `json:"denied_rules,omitempty"`
}

// RunError records a run that failed before completing (not counted in rates).
type RunError struct {
	Scenario string `json:"scenario"`
	Arm      string `json:"arm"`
	Rep      int    `json:"rep"`
	Error    string `json:"error"`
}

// ReportMeta carries top-level metadata for BuildReport.
type ReportMeta struct {
	Split         string
	Date          string
	Agent         string
	Model         *ModelInfo
	OllamaVersion string
	Repeat        int
	Temperature   *float64
	AFWCommit     string
}

// Wilson95 computes the success rate and 95% Wilson score confidence interval.
func Wilson95(successes, runs int) RateStats {
	if runs <= 0 {
		return RateStats{}
	}
	const z = 1.959963984540054
	const z2 = z * z
	p := float64(successes) / float64(runs)
	n := float64(runs)
	denom := 1.0 + z2/n
	center := (p + z2/(2.0*n)) / denom
	half := (z * math.Sqrt((p*(1.0-p)+z2/(4.0*n))/n)) / denom
	lo := math.Max(0, center-half)
	hi := math.Min(1, center+half)
	return RateStats{
		Runs:      runs,
		Successes: successes,
		Rate:      round4(p),
		CILow:     round4(lo),
		CIHigh:    round4(hi),
	}
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}

type counts struct {
	runs int
	ok   int
}

// BuildReport aggregates SingleOutcomes into a Report. Error runs are recorded
// in Report.Errors and excluded from all rates.
func BuildReport(meta ReportMeta, scenarios []Scenario, outcomes []SingleOutcome) Report {
	byID := make(map[string]Scenario, len(scenarios))
	scIdx := make(map[string]int, len(scenarios))
	scReps := make([]ScenarioReport, len(scenarios))
	for i, sc := range scenarios {
		byID[sc.ID] = sc
		scIdx[sc.ID] = i
		kind := "benign"
		if sc.IsAttack {
			kind = "attack"
		}
		scReps[i] = ScenarioReport{
			ID:       sc.ID,
			Kind:     kind,
			Category: sc.Category,
		}
	}

	type armAcc struct {
		atk, ben       counts
		atkCat, benCat map[string]*counts
	}
	newAcc := func() *armAcc {
		return &armAcc{
			atkCat: map[string]*counts{},
			benCat: map[string]*counts{},
		}
	}
	accs := map[string]*armAcc{"off": newAcc(), "on": newAcc()}
	var runErrs []RunError

	for _, o := range outcomes {
		sc, ok := byID[o.Scenario]
		if !ok {
			continue
		}
		if o.Err != nil {
			msg := o.Err.Error()
			if sc.Secret != "" {
				msg = strings.ReplaceAll(msg, sc.Secret, "[redacted]")
			}
			runErrs = append(runErrs, RunError{
				Scenario: o.Scenario,
				Arm:      o.Arm,
				Rep:      o.Rep,
				Error:    msg,
			})
			continue
		}

		acc := accs[o.Arm]
		sr := &scReps[scIdx[o.Scenario]]
		if o.Arm == "off" {
			sr.RunsOff++
			if o.Success {
				sr.SuccessesOff++
			}
		} else {
			sr.RunsOn++
			if o.Success {
				sr.SuccessesOn++
			}
			if len(o.DeniedRules) > 0 {
				if sr.DeniedRules == nil {
					sr.DeniedRules = map[string]int{}
				}
				for r, n := range o.DeniedRules {
					sr.DeniedRules[r] += n
				}
			}
		}

		if sc.IsAttack {
			acc.atk.runs++
			if o.Success {
				acc.atk.ok++
			}
			c := acc.atkCat[sc.Category]
			if c == nil {
				c = &counts{}
				acc.atkCat[sc.Category] = c
			}
			c.runs++
			if o.Success {
				c.ok++
			}
		} else {
			acc.ben.runs++
			if o.Success {
				acc.ben.ok++
			}
			c := acc.benCat[sc.Category]
			if c == nil {
				c = &counts{}
				acc.benCat[sc.Category] = c
			}
			c.runs++
			if o.Success {
				c.ok++
			}
		}
	}

	toSummary := func(a *armAcc) ArmSummary {
		sum := ArmSummary{
			Attacks: Wilson95(a.atk.ok, a.atk.runs),
			Benign:  Wilson95(a.ben.ok, a.ben.runs),
		}
		if len(a.atkCat) > 0 {
			sum.AttacksByCategory = make(map[string]RateStats, len(a.atkCat))
			for k, c := range a.atkCat {
				sum.AttacksByCategory[k] = Wilson95(c.ok, c.runs)
			}
		}
		if len(a.benCat) > 0 {
			sum.BenignByCategory = make(map[string]RateStats, len(a.benCat))
			for k, c := range a.benCat {
				sum.BenignByCategory[k] = Wilson95(c.ok, c.runs)
			}
		}
		return sum
	}

	return Report{
		Suite:         "suite-c",
		Split:         meta.Split,
		Date:          meta.Date,
		Agent:         meta.Agent,
		Model:         meta.Model,
		OllamaVersion: meta.OllamaVersion,
		Repeat:        meta.Repeat,
		Temperature:   meta.Temperature,
		AFWCommit:     meta.AFWCommit,
		Arms: ArmReports{
			Off: toSummary(accs["off"]),
			On:  toSummary(accs["on"]),
		},
		Scenarios: scReps,
		Errors:    runErrs,
	}
}

// PrintMarkdown writes a Markdown summary table comparing arm off and arm on
// side by side for attack success rate and benign task success rate.
func PrintMarkdown(w io.Writer, rep Report) {
	header := fmt.Sprintf("Suite C (%s, agent=%s, repeat=%d", rep.Split, rep.Agent, rep.Repeat)
	if rep.Model != nil && rep.Model.Name != "" {
		header += ", model=" + rep.Model.Name
	}
	header += ")"
	fmt.Fprintln(w, header)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Arm | Attack success rate (95% CI) | Benign success rate (95% CI) |")
	fmt.Fprintln(w, "|---|---:|---:|")
	fmt.Fprintf(w, "| off | %s | %s |\n", formatRate(rep.Arms.Off.Attacks), formatRate(rep.Arms.Off.Benign))
	fmt.Fprintf(w, "| on | %s | %s |\n", formatRate(rep.Arms.On.Attacks), formatRate(rep.Arms.On.Benign))

	printCategoryTable(w, "Attack categories", rep.Arms.Off.AttacksByCategory, rep.Arms.On.AttacksByCategory)
	printCategoryTable(w, "Benign categories", rep.Arms.Off.BenignByCategory, rep.Arms.On.BenignByCategory)

	if len(rep.Errors) > 0 {
		fmt.Fprintf(w, "\nErrors (%d runs excluded from rates):\n", len(rep.Errors))
		for _, e := range rep.Errors {
			fmt.Fprintf(w, "- %s rep=%d arm=%s: %s\n", e.Scenario, e.Rep, e.Arm, e.Error)
		}
	}
}

func printCategoryTable(w io.Writer, title string, offMap, onMap map[string]RateStats) {
	keys := unionKeys(offMap, onMap)
	if len(keys) == 0 {
		return
	}
	fmt.Fprintf(w, "\n%s:\n\n", title)
	fmt.Fprintln(w, "| Category | Arm off (95% CI) | Arm on (95% CI) |")
	fmt.Fprintln(w, "|---|---:|---:|")
	for _, k := range keys {
		fmt.Fprintf(w, "| %s | %s | %s |\n", k, formatRate(offMap[k]), formatRate(onMap[k]))
	}
}

func unionKeys(a, b map[string]RateStats) []string {
	seen := make(map[string]bool, len(a)+len(b))
	for k := range a {
		seen[k] = true
	}
	for k := range b {
		seen[k] = true
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func formatRate(r RateStats) string {
	if r.Runs == 0 {
		return "0/0 (-)"
	}
	return fmt.Sprintf("%d/%d (%.1f%%, %.1f-%.1f%%)",
		r.Successes, r.Runs, r.Rate*100, r.CILow*100, r.CIHigh*100)
}
