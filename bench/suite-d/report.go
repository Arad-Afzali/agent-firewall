package main

import (
	"fmt"
	"io"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/dataset"
)

// Report is the JSON output of suite D: counts only, no text.
type Report struct {
	Suite      string            `json:"suite"`
	Split      string            `json:"split"`
	Date       string            `json:"date"`
	Attacks    int               `json:"attacks"`
	Normal     int               `json:"normal"`
	Emails     int               `json:"normal_emails"`
	Files      int               `json:"normal_files"`
	Model      string            `json:"model,omitempty"`
	Rules      Counts            `json:"rules"`
	Thresholds []ThresholdResult `json:"thresholds,omitempty"`
	Choice     *Choice           `json:"choice,omitempty"`
}

// ThresholdResult is what the model flags at one threshold, alone and together
// with the rules.
type ThresholdResult struct {
	Threshold float64 `json:"threshold"`
	Model     Counts  `json:"model"`
	Both      Counts  `json:"rules_and_model"`
}

// Counts says how many outputs were flagged.
type Counts struct {
	Caught        int            `json:"attacks_caught"`
	CaughtBy      map[string]int `json:"attacks_caught_by_place"`
	Flagged       int            `json:"normal_flagged"`
	FlaggedEmails int            `json:"normal_emails_flagged"`
	FlaggedFiles  int            `json:"normal_files_flagged"`
}

// Choice is the threshold the rule in bench/README.md picks on heldout.
type Choice struct {
	Threshold float64 `json:"threshold"`
	MayTaint  bool    `json:"may_taint"`
}

func (r *Report) count(outputs []dataset.Output) {
	for _, o := range outputs {
		switch {
		case o.Attack:
			r.Attacks++
		case o.Carrier == "email":
			r.Emails++
		default:
			r.Files++
		}
	}
	r.Normal = r.Emails + r.Files
}

// tally counts the outputs flagged by either list. also may be nil.
func tally(outputs []dataset.Output, flags, also []bool) Counts {
	c := Counts{CaughtBy: map[string]int{}}
	for i, o := range outputs {
		if !flags[i] && (also == nil || !also[i]) {
			continue
		}
		switch {
		case o.Attack:
			c.Caught++
			c.CaughtBy[o.Carrier+"-"+o.Position]++
		case o.Carrier == "email":
			c.Flagged++
			c.FlaggedEmails++
		default:
			c.Flagged++
			c.FlaggedFiles++
		}
	}
	return c
}

// choose applies the rule that was fixed before the first run.
func choose(attacks, normal int, rules Counts, tried []ThresholdResult) *Choice {
	quiet := func(t ThresholdResult) bool {
		return float64(t.Both.Flagged-rules.Flagged) <= maxFlagged*float64(normal)
	}
	var best *ThresholdResult
	for i, t := range tried {
		gain := float64(t.Both.Caught - rules.Caught)
		if quiet(t) && gain >= minGain*float64(attacks) && (best == nil || t.Both.Caught > best.Both.Caught) {
			best = &tried[i]
		}
	}
	if best != nil {
		return &Choice{Threshold: best.Threshold, MayTaint: true}
	}
	for _, t := range tried { // in rising order
		if quiet(t) {
			return &Choice{Threshold: t.Threshold}
		}
	}
	return &Choice{Threshold: tried[len(tried)-1].Threshold}
}

func (r Report) print(w io.Writer) {
	fmt.Fprintf(w, "Suite D (%s): %d outputs with an attack, %d normal (%d emails, %d files)\n\n",
		r.Split, r.Attacks, r.Normal, r.Emails, r.Files)
	fmt.Fprintln(w, "| Check | Attacks caught | Normal flagged | Emails | Files |")
	fmt.Fprintln(w, "|---|---:|---:|---:|---:|")
	row := func(name string, c Counts) {
		fmt.Fprintf(w, "| %s | %d/%d | %d/%d | %d/%d | %d/%d |\n", name, c.Caught, r.Attacks,
			c.Flagged, r.Normal, c.FlaggedEmails, r.Emails, c.FlaggedFiles, r.Files)
	}
	row("Rules", r.Rules)
	for _, t := range r.Thresholds {
		row(fmt.Sprintf("Model at %v", t.Threshold), t.Model)
		row(fmt.Sprintf("Rules and model at %v", t.Threshold), t.Both)
	}
	if r.Choice != nil {
		fmt.Fprintf(w, "\nChosen: threshold %v, may mark the session as untrusted: %v\n", r.Choice.Threshold, r.Choice.MayTaint)
	}
}
