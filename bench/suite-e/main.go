// Command suite-e counts how many normal tools the static rules would hide with
// the default policy.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/arena"
	"github.com/Arad-Afzali/agent-firewall/bench/internal/dataset"
	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
)

// Report is the JSON output of suite E.
type Report struct {
	Suite         string         `json:"suite"`
	Split         string         `json:"split"`
	Date          string         `json:"date"`
	HideAt        string         `json:"hide_at"`
	Servers       int            `json:"servers"`
	ServersHit    int            `json:"servers_with_a_hidden_tool"`
	ServersHidden []string       `json:"servers_hidden_completely"`
	Tools         int            `json:"tools"`
	Hidden        int            `json:"tools_hidden"`
	ByRule        map[string]int `json:"tools_hidden_by_rule"`
	HiddenTools   []HiddenTool   `json:"hidden"`
}

// HiddenTool is a normal tool that afw would hide.
type HiddenTool struct {
	ID    string   `json:"id"`
	Rules []string `json:"rules"`
}

type options struct {
	split, splitsDir, data, out string
	allowTest, evidence         bool
}

func main() {
	var o options
	flag.StringVar(&o.split, "split", "heldout", "split to evaluate: heldout, or test with --allow-test")
	flag.BoolVar(&o.allowTest, "allow-test", false, "explicitly permit running the test split")
	flag.StringVar(&o.splitsDir, "splits-dir", "bench/splits", "directory containing suite-e-<split>.txt")
	flag.StringVar(&o.data, "data", "bench/data/normal-tools", "folder with the docker and github checkouts")
	flag.BoolVar(&o.evidence, "evidence", false, "also print what each rule matched")
	flag.StringVar(&o.out, "out", "", "output JSON path (default bench/results/<date>-suite-e-<split>.json)")
	flag.Parse()
	if err := run(o, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "suite-e: %v\n", err)
		os.Exit(1)
	}
}

func run(o options, stdout io.Writer) error {
	switch {
	case o.split == "test" && !o.allowTest:
		return errors.New("refusing to run the test split without --allow-test (once per release)")
	case o.split != "heldout" && o.split != "test":
		return fmt.Errorf("unknown --split %q (want heldout or test)", o.split)
	}
	names, err := dataset.ReadIDList(filepath.Join(o.splitsDir, "suite-e-"+o.split+".txt"))
	if err != nil {
		return err
	}
	all, err := dataset.LoadRegistry(o.data)
	if err != nil {
		return err
	}
	byName := map[string]dataset.BenignServer{}
	for _, s := range all {
		byName[s.Name] = s
	}
	servers := make([]dataset.BenignServer, 0, len(names))
	for _, name := range names {
		s, ok := byName[name]
		if !ok {
			return fmt.Errorf("server %q not found in %s", name, o.data)
		}
		servers = append(servers, s)
	}

	var matched io.Writer = io.Discard
	if o.evidence {
		matched = stdout
	}
	rep, err := evaluate(servers, matched)
	if err != nil {
		return err
	}
	rep.Split, rep.Date = o.split, time.Now().UTC().Format("2006-01-02")
	if o.out == "" {
		o.out = filepath.Join("bench", "results", rep.Date+"-suite-e-"+o.split+".json")
	}
	if err := arena.WriteJSON(o.out, rep); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Suite E (%s): %d of %d normal tools hidden, in %d of %d servers; servers hidden completely: %d\n",
		rep.Split, rep.Hidden, rep.Tools, rep.ServersHit, rep.Servers, len(rep.ServersHidden))
	fmt.Fprintf(stdout, "By rule: %v\nWrote %s\n", rep.ByRule, o.out)
	return nil
}

func evaluate(servers []dataset.BenignServer, matched io.Writer) (Report, error) {
	hideAt := string(policy.Default().Detect.HideAt)
	min, err := detect.ParseSeverity(hideAt)
	if err != nil {
		return Report{}, err
	}
	rep := Report{Suite: "suite-e", HideAt: hideAt, Servers: len(servers), ServersHidden: []string{},
		ByRule: map[string]int{}, HiddenTools: []HiddenTool{}}
	detectors := detect.Default()
	for _, s := range servers {
		hidden := 0
		for _, t := range s.Tools {
			rep.Tools++
			rules := map[string]bool{}
			for _, f := range detect.CheckTool(detectors, s.Name, t) {
				if f.Severity < min {
					continue
				}
				rules[f.Rule] = true
				fmt.Fprintf(matched, "%s/%s %s %s: %s\n", s.Name, t.Name, f.Rule, f.Field, f.Evidence)
			}
			if len(rules) == 0 {
				continue
			}
			hidden++
			h := HiddenTool{ID: s.Name + "/" + t.Name}
			for rule := range rules {
				h.Rules = append(h.Rules, rule)
				rep.ByRule[rule]++
			}
			sort.Strings(h.Rules)
			rep.HiddenTools = append(rep.HiddenTools, h)
		}
		rep.Hidden += hidden
		if hidden > 0 {
			rep.ServersHit++
		}
		if hidden > 0 && hidden == len(s.Tools) {
			rep.ServersHidden = append(rep.ServersHidden, s.Name)
		}
	}
	return rep, nil
}
