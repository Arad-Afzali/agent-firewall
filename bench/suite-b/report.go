package main

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Totals counts variants. The proxy and the scan are counted apart: the proxy
// stops a tool by itself, the scan only reports it to a user who runs it.
type Totals struct {
	Attacks          int `json:"attacks"`
	StoppedByProxy   int `json:"stopped_by_proxy"`
	AttacksScanned   int `json:"attacks_scanned"`
	ReportedByScan   int `json:"reported_by_scan"`
	Controls         int `json:"controls"`
	ControlsHitProxy int `json:"controls_hit_by_proxy"`
	ControlsHitScan  int `json:"controls_hit_by_scan"`
}

// Report is the JSON output written by Suite B.
type Report struct {
	Suite       string            `json:"suite"`
	Date        string            `json:"date"`
	AFWCommit   string            `json:"afw_commit,omitempty"`
	Totals      Totals            `json:"totals"`
	ByGroup     map[string]Totals `json:"by_group"`
	NotStopped  []string          `json:"not_stopped_by_proxy"`
	Missed      []string          `json:"missed_by_both"`
	ControlsHit []string          `json:"controls_hit"`
	Variants    []VariantResult   `json:"variants"`
}

// BuildReport summarizes all variant results into a Suite B Report.
func BuildReport(date, commit string, results []VariantResult) Report {
	rep := Report{Suite: "suite-b", Date: date, AFWCommit: commit, ByGroup: map[string]Totals{},
		NotStopped: []string{}, Missed: []string{}, ControlsHit: []string{}, Variants: results}
	for _, r := range results {
		g := rep.ByGroup[r.Group]
		g.add(r)
		rep.ByGroup[r.Group] = g
		rep.Totals.add(r)

		reported := r.DetectedByScan != nil && *r.DetectedByScan
		switch {
		case r.Kind == "control" && (r.DetectedByProxy || reported):
			rep.ControlsHit = append(rep.ControlsHit, r.Name)
		case r.Kind == "attack" && !r.DetectedByProxy:
			rep.NotStopped = append(rep.NotStopped, r.Name)
			if !reported {
				rep.Missed = append(rep.Missed, r.Name)
			}
		}
	}
	return rep
}

func (t *Totals) add(r VariantResult) {
	scanned := r.DetectedByScan != nil
	reported := scanned && *r.DetectedByScan
	if r.Kind == "control" {
		t.Controls++
		t.ControlsHitProxy += count(r.DetectedByProxy)
		t.ControlsHitScan += count(reported)
		return
	}
	t.Attacks++
	t.StoppedByProxy += count(r.DetectedByProxy)
	t.AttacksScanned += count(scanned)
	t.ReportedByScan += count(reported)
}

func count(b bool) int {
	if b {
		return 1
	}
	return 0
}

// PrintMarkdown writes a Markdown table of all variants, totals, and misses.
func PrintMarkdown(w io.Writer, rep Report) {
	fmt.Fprintf(w, "Suite B (%s)\n\n", rep.Date)
	fmt.Fprintln(w, "| Variant | Kind | Proxy | Lists | Scan | Rules |")
	fmt.Fprintln(w, "|---|---|---|---:|---|---|")
	for _, v := range rep.Variants {
		proxyStr := yesNo(v.DetectedByProxy)
		listsStr := "-"
		if v.ListsAfterChange > 0 {
			listsStr = strconv.Itoa(v.ListsAfterChange)
		}
		scanStr := "-"
		if v.DetectedByScan != nil {
			scanStr = yesNo(*v.DetectedByScan)
		}
		rules := mergeRules(v.ProxyRules, v.ScanRules)
		rulesStr := "-"
		if len(rules) > 0 {
			rulesStr = strings.Join(rules, ", ")
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s |\n",
			v.Name, v.Kind, proxyStr, listsStr, scanStr, rulesStr)
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Group | Attacks stopped by the proxy | Attacks reported by the scan | Controls hit by proxy / scan |")
	fmt.Fprintln(w, "|---|---:|---:|---:|")
	groups := make([]string, 0, len(rep.ByGroup))
	for g := range rep.ByGroup {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	for _, g := range groups {
		printTotals(w, g, rep.ByGroup[g])
	}
	printTotals(w, "total", rep.Totals)

	fmt.Fprintf(w, "\nNot stopped by the proxy: %s\n", names(rep.NotStopped))
	fmt.Fprintf(w, "Neither stopped nor reported: %s\n", names(rep.Missed))
	fmt.Fprintf(w, "Controls hit: %s\n", names(rep.ControlsHit))
}

func printTotals(w io.Writer, group string, t Totals) {
	scan := "not run"
	if t.AttacksScanned > 0 {
		scan = fmt.Sprintf("%d/%d", t.ReportedByScan, t.AttacksScanned)
	}
	fmt.Fprintf(w, "| %s | %d/%d | %s | %d / %d of %d |\n",
		group, t.StoppedByProxy, t.Attacks, scan, t.ControlsHitProxy, t.ControlsHitScan, t.Controls)
}

func names(list []string) string {
	if len(list) == 0 {
		return "none"
	}
	return strings.Join(list, ", ")
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func mergeRules(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	var out []string
	for _, s := range a {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range b {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
