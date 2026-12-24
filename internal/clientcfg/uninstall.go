package clientcfg

import (
	"fmt"
	"sort"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/paths"
)

// UninstallOptions configures an Uninstall operation.
type UninstallOptions struct {
	Home        string
	CWD         string
	Client      string
	Project     bool
	All         bool
	DryRun      bool
	StateDir    string
	Now         func() time.Time
	BeforeWrite func(path string)
}

// Uninstall reverses afw install in place using install.json, or unwraps all
// afw-wrapped entries when opts.All is true.
func Uninstall(opts UninstallOptions) (OpReport, error) {
	if opts.Client != "" && !validClient(opts.Client) {
		return OpReport{}, fmt.Errorf("unknown client %q", opts.Client)
	}
	stateDir, err := resolveStateDir(opts.StateDir, opts.DryRun)
	if err != nil {
		return OpReport{}, err
	}
	if !opts.DryRun {
		unlock, err := paths.Lock(recordPath(stateDir))
		if err != nil {
			return OpReport{}, fmt.Errorf("clientcfg: lock install record: %w", err)
		}
		defer unlock()
	}
	rec, err := loadRecord(recordPath(stateDir))
	if err != nil {
		return OpReport{}, err
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var report OpReport
	handled := map[string]bool{}
	for _, recPath := range sortedRecordPaths(rec, opts.Client) {
		rf := rec.Files[recPath]
		handled[recPath] = true
		fr := uninstallRecorded(recPath, rf, stateDir, rec, opts, nowFn)
		report.Files = append(report.Files, fr)
	}

	for _, t := range discoverTargets(opts.Home, opts.CWD, opts.Client, opts.Project) {
		fr, ok := uninstallDiscovered(t, stateDir, opts, nowFn, handled)
		if ok {
			report.Files = append(report.Files, fr)
		}
	}
	return report, nil
}

func uninstallRecorded(
	recPath string,
	rf *RecordedFile,
	stateDir string,
	rec *InstallRecord,
	opts UninstallOptions,
	nowFn func() time.Time,
) FileResult {
	t := configTarget{
		client:          rf.Client,
		scope:           rf.Scope,
		path:            recPath,
		includeProjects: rf.Client == ClaudeCode && rf.Scope == ScopeUser,
	}
	fr := FileResult{Client: rf.Client, Scope: rf.Scope, Path: recPath, ResolvedPath: recPath}

	resolved, exists, err := resolveTargetPath(t)
	if err != nil {
		fr.Err = err
		return fr
	}
	if !exists {
		fr.Missing = true
		fr.Err = dropFromRecord(rec, recPath, stateDir, opts.DryRun)
		return fr
	}
	fr.ResolvedPath = resolved
	fr.Err = fileEdit{
		client: t.client, stateDir: stateDir, dryRun: opts.DryRun, now: nowFn, beforeWrite: opts.BeforeWrite,
		edit: func(data []byte) (RewriteResult, error) {
			return Unwrap(data, t.includeProjects, rf.Entries, opts.All)
		},
	}.run(&fr)
	if fr.Err == nil {
		fr.Err = dropFromRecord(rec, recPath, stateDir, opts.DryRun)
	}
	return fr
}

// dropFromRecord forgets a file whose entries are all handled.
func dropFromRecord(rec *InstallRecord, recPath, stateDir string, dryRun bool) error {
	if dryRun {
		return nil
	}
	delete(rec.Files, recPath)
	return saveRecord(recordPath(stateDir), rec)
}

func uninstallDiscovered(
	t configTarget,
	stateDir string,
	opts UninstallOptions,
	nowFn func() time.Time,
	handled map[string]bool,
) (FileResult, bool) {
	fr := FileResult{Client: t.client, Scope: t.scope, Path: t.path}
	resolved, exists, err := resolveTargetPath(t)
	if err != nil {
		if opts.All {
			fr.Err = err
			return fr, true
		}
		return FileResult{}, false
	}
	if !exists || handled[resolved] {
		return FileResult{}, false
	}
	handled[resolved] = true
	fr.ResolvedPath = resolved

	if !opts.All {
		// Only a hint about what stays, so an unreadable file is not an error.
		data, _, err := readVerifiedFile(resolved, false)
		if err != nil {
			return FileResult{}, false
		}
		res, err := Unwrap(data, t.includeProjects, nil, false)
		if err != nil || len(res.Entries) == 0 {
			return FileResult{}, false
		}
		fr.Entries = res.Entries
		return fr, true
	}

	fr.Err = fileEdit{
		client: t.client, stateDir: stateDir, dryRun: opts.DryRun, now: nowFn, beforeWrite: opts.BeforeWrite,
		edit: func(data []byte) (RewriteResult, error) { return Unwrap(data, t.includeProjects, nil, true) },
	}.run(&fr)
	return fr, fr.Err != nil || len(fr.Entries) > 0
}

func sortedRecordPaths(rec *InstallRecord, client string) []string {
	var pathsList []string
	for p, rf := range rec.Files {
		if client == "" || rf.Client == client {
			pathsList = append(pathsList, p)
		}
	}
	sort.Slice(pathsList, func(i, j int) bool {
		a, b := rec.Files[pathsList[i]], rec.Files[pathsList[j]]
		if a.Client != b.Client {
			return a.Client < b.Client
		}
		return pathsList[i] < pathsList[j]
	})
	return pathsList
}
