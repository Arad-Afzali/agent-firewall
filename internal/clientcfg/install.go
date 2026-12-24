package clientcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Arad-Afzali/agent-firewall/internal/paths"
)

// InstallOptions configures an Install operation.
type InstallOptions struct {
	Home        string
	CWD         string
	Client      string
	Project     bool
	DryRun      bool
	AfwPath     string
	StateDir    string
	Now         func() time.Time
	BeforeWrite func(path string)
}

// FileResult summarizes the outcome for one config file.
type FileResult struct {
	Client       string
	Scope        string
	Path         string
	ResolvedPath string
	Changed      bool
	Missing      bool
	BackupPath   string
	Entries      []EntryResult
	Err          error
}

// NameConflict reports a server name that runs different commands in different
// wrapped entries (afw.lock stores one entry per server name).
type NameConflict struct {
	Name string
}

// OpReport is the full outcome of an Install or Uninstall call.
type OpReport struct {
	Files     []FileResult
	Conflicts []NameConflict
}

// HasProblems reports whether any file or server entry failed.
func (r OpReport) HasProblems() bool {
	for _, f := range r.Files {
		if f.Err != nil {
			return true
		}
		for _, e := range f.Entries {
			if e.Status == StatusProblem {
				return true
			}
		}
	}
	return false
}

// AnyChanged reports whether at least one config file was (or would be) written.
func (r OpReport) AnyChanged() bool {
	for _, f := range r.Files {
		if f.Changed {
			return true
		}
	}
	return false
}

// ValidateExecutable checks that exePath can be written into client configs.
// It makes the path absolute without resolving symlinks so package-manager
// links survive upgrades, and rejects temporary go-build paths or binaries
// whose base name is not afw.
func ValidateExecutable(exePath string) (string, error) {
	if exePath == "" {
		return "", errors.New("afw executable path is empty")
	}
	abs, err := filepath.Abs(exePath)
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	if !utf8.ValidString(abs) {
		return "", errors.New("refusing to install: executable path is not valid UTF-8 and cannot be written as JSON")
	}
	base := strings.TrimSuffix(filepath.Base(abs), ".exe")
	if base != "afw" {
		return "", errors.New("refusing to install: executable base name must be afw")
	}
	for _, elem := range strings.Split(filepath.ToSlash(abs), "/") {
		if strings.HasPrefix(elem, "go-build") {
			return "", errors.New("refusing to install: executable is in a temporary go-build directory; build afw first")
		}
	}
	return abs, nil
}

type configTarget struct {
	client          string
	scope           string
	path            string
	includeProjects bool
}

// Install wraps stdio MCP server entries in client configs so they run behind afw.
func Install(opts InstallOptions) (OpReport, error) {
	if opts.Client != "" && !validClient(opts.Client) {
		return OpReport{}, fmt.Errorf("unknown client %q", opts.Client)
	}
	afwPath, err := ValidateExecutable(opts.AfwPath)
	if err != nil {
		return OpReport{}, err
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
	seenResolved := map[string]bool{}
	for _, t := range discoverTargets(opts.Home, opts.CWD, opts.Client, true) {
		if t.scope == ScopeProject && !opts.Project {
			fr, ok := inspectSkippedProject(t, afwPath, seenResolved)
			if ok {
				report.Files = append(report.Files, fr)
			}
			continue
		}
		fr, ok := installOne(t, afwPath, stateDir, rec, opts.DryRun, nowFn, opts.BeforeWrite, seenResolved)
		if ok {
			report.Files = append(report.Files, fr)
		}
	}
	report.Conflicts = findNameConflicts(report.Files)
	return report, nil
}

func resolveStateDir(override string, dryRun bool) (string, error) {
	if override != "" {
		if !dryRun {
			if err := os.MkdirAll(override, 0o700); err != nil {
				return "", fmt.Errorf("clientcfg: create state dir: %w", err)
			}
			if err := os.Chmod(override, 0o700); err != nil {
				return "", fmt.Errorf("clientcfg: chmod state dir: %w", err)
			}
		}
		return override, nil
	}
	if dryRun {
		return paths.StateDirPath()
	}
	return paths.StateDir()
}

func discoverTargets(home, cwd, client string, includeProject bool) []configTarget {
	all := []configTarget{
		{client: ClaudeCode, scope: ScopeUser, path: filepath.Join(home, ".claude.json"), includeProjects: true},
		{client: ClaudeDesktop, scope: ScopeUser, path: desktopPath(home, goos)},
		{client: Cursor, scope: ScopeUser, path: filepath.Join(home, ".cursor", "mcp.json")},
	}
	if includeProject && cwd != "" {
		all = append(all,
			configTarget{client: ClaudeCode, scope: ScopeProject, path: filepath.Join(cwd, ".mcp.json")},
			configTarget{client: Cursor, scope: ScopeProject, path: filepath.Join(cwd, ".cursor", "mcp.json")},
		)
	}
	var out []configTarget
	for _, t := range all {
		if client == "" || t.client == client {
			out = append(out, t)
		}
	}
	return out
}

func inspectSkippedProject(t configTarget, afwPath string, seen map[string]bool) (FileResult, bool) {
	fr := FileResult{Client: t.client, Scope: t.scope, Path: t.path}
	resolved, exists, err := resolveTargetPath(t)
	if err != nil {
		fr.Err = err
		return fr, true
	}
	if !exists || seen[resolved] {
		return FileResult{}, false
	}
	seen[resolved] = true
	fr.ResolvedPath = resolved

	data, _, err := readVerifiedFile(resolved, false)
	if err != nil {
		fr.Err = err
		return fr, true
	}
	res, err := Wrap(data, afwPath, false)
	if err != nil {
		fr.Err = err
		return fr, true
	}
	for i := range res.Entries {
		if res.Entries[i].Status == StatusWrapped {
			res.Entries[i].Status = StatusSkipped
			res.Entries[i].Message = "project config, use --project"
		}
	}
	if len(res.Entries) == 0 {
		return FileResult{}, false
	}
	fr.Entries = res.Entries
	return fr, true
}

func installOne(
	t configTarget,
	afwPath, stateDir string,
	rec *InstallRecord,
	dryRun bool,
	nowFn func() time.Time,
	beforeWrite func(string),
	seen map[string]bool,
) (FileResult, bool) {
	fr := FileResult{Client: t.client, Scope: t.scope, Path: t.path}
	resolved, exists, err := resolveTargetPath(t)
	if err != nil {
		fr.Err = err
		return fr, true
	}
	if !exists || seen[resolved] {
		return FileResult{}, false
	}
	seen[resolved] = true
	fr.ResolvedPath = resolved

	base := rec.Files
	fr.Err = fileEdit{
		client: t.client, stateDir: stateDir, dryRun: dryRun, now: nowFn, beforeWrite: beforeWrite,
		edit: func(data []byte) (RewriteResult, error) { return Wrap(data, afwPath, t.includeProjects) },
		record: func(res RewriteResult) error {
			next := cloneRecord(&InstallRecord{Files: base})
			mergeRecord(next, resolved, t.client, t.scope, wrappedRecordedEntries(res.Entries))
			rec.Files = next.Files
			return saveRecord(recordPath(stateDir), rec)
		},
	}.run(&fr)
	return fr, fr.Err != nil || len(fr.Entries) > 0
}

func wrappedRecordedEntries(entries []EntryResult) []RecordedEntry {
	var out []RecordedEntry
	for _, e := range entries {
		if e.Status == StatusWrapped {
			out = append(out, RecordedEntry{
				Path:      clonePath(e.Path),
				Name:      e.Name,
				AddedArgs: e.AddedArgs,
			})
		}
	}
	return out
}

func findNameConflicts(files []FileResult) []NameConflict {
	seen := map[string]string{}
	conflicted := map[string]bool{}
	for _, f := range files {
		for _, e := range f.Entries {
			if e.Status != StatusWrapped && e.Status != StatusAlready {
				continue
			}
			sigBytes, _ := json.Marshal(append([]string{e.Command}, e.Args...))
			sig := string(sigBytes)
			if prev, ok := seen[e.Name]; ok && prev != sig {
				conflicted[e.Name] = true
			} else {
				seen[e.Name] = sig
			}
		}
	}
	if len(conflicted) == 0 {
		return nil
	}
	names := make([]string, 0, len(conflicted))
	for n := range conflicted {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]NameConflict, len(names))
	for i, n := range names {
		out[i] = NameConflict{Name: n}
	}
	return out
}
