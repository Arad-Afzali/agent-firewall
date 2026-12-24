package clientcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/paths"
)

const (
	recordVersion = 1
	maxRecordSize = 16 << 20
)

// InstallRecord is persisted at StateDir()/install.json and tracks which
// entries afw install wrapped in each resolved config file.
type InstallRecord struct {
	Version int                      `json:"version"`
	Files   map[string]*RecordedFile `json:"files"`
}

// RecordedFile lists the entries afw install wrapped in one config file.
type RecordedFile struct {
	Client  string          `json:"client"`
	Scope   string          `json:"scope"`
	Entries []RecordedEntry `json:"entries"`
}

func recordPath(stateDir string) string {
	return filepath.Join(stateDir, "install.json")
}

func emptyRecord() *InstallRecord {
	return &InstallRecord{
		Version: recordVersion,
		Files:   map[string]*RecordedFile{},
	}
}

// loadRecord reads and strictly validates install.json. A missing file returns
// an empty record; any unreadable or malformed file returns an error.
func loadRecord(path string) (*InstallRecord, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return emptyRecord(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("clientcfg: read install record: %w", err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("clientcfg: stat install record: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("clientcfg: install record is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRecordSize+1))
	if err != nil {
		return nil, fmt.Errorf("clientcfg: read install record: %w", err)
	}
	if len(data) > maxRecordSize {
		return nil, errors.New("clientcfg: install record is too large")
	}
	if !json.Valid(data) {
		return nil, errors.New("clientcfg: install record is not valid JSON")
	}

	var rec InstallRecord
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return nil, errors.New("clientcfg: install record is corrupt")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("clientcfg: install record has trailing data")
	}
	if err := validateRecord(&rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func validateRecord(rec *InstallRecord) error {
	if rec.Version != recordVersion {
		return fmt.Errorf("clientcfg: unsupported install record version %d", rec.Version)
	}
	if rec.Files == nil {
		return errors.New("clientcfg: install record missing files object")
	}
	for p, rf := range rec.Files {
		if p == "" || rf == nil {
			return errors.New("clientcfg: install record has empty file entry")
		}
		if !validClient(rf.Client) {
			return errors.New("clientcfg: install record has unknown client")
		}
		if rf.Scope != ScopeUser && rf.Scope != ScopeProject {
			return errors.New("clientcfg: install record has unknown scope")
		}
		for _, e := range rf.Entries {
			if !validEntryPath(e.Path) || e.Name == "" {
				return errors.New("clientcfg: install record has invalid entry")
			}
		}
	}
	return nil
}

func validClient(c string) bool {
	return c == ClaudeCode || c == ClaudeDesktop || c == Cursor
}

func validEntryPath(p []string) bool {
	if len(p) == 1 && p[0] == "mcpServers" {
		return true
	}
	if len(p) == 3 && p[0] == "projects" && p[2] == "mcpServers" {
		return true
	}
	return false
}

func saveRecord(path string, rec *InstallRecord) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("clientcfg: encode install record: %w", err)
	}
	data = append(data, '\n')
	if err := paths.WriteFileAtomic(path, data, 0o600); err != nil {
		return fmt.Errorf("clientcfg: write install record: %w", err)
	}
	return nil
}

func cloneRecord(rec *InstallRecord) *InstallRecord {
	cp := emptyRecord()
	for k, rf := range rec.Files {
		entries := make([]RecordedEntry, len(rf.Entries))
		for i, e := range rf.Entries {
			entries[i] = RecordedEntry{
				Path:      clonePath(e.Path),
				Name:      e.Name,
				AddedArgs: e.AddedArgs,
			}
		}
		cp.Files[k] = &RecordedFile{
			Client:  rf.Client,
			Scope:   rf.Scope,
			Entries: entries,
		}
	}
	return cp
}

// mergeRecord adds newly wrapped entries for resolvedPath into rec while
// keeping any previously recorded entries intact.
func mergeRecord(rec *InstallRecord, resolvedPath, client, scope string, wrapped []RecordedEntry) {
	rf, ok := rec.Files[resolvedPath]
	if !ok {
		rf = &RecordedFile{Client: client, Scope: scope}
		rec.Files[resolvedPath] = rf
	} else {
		rf.Client = client
		rf.Scope = scope
	}
	index := make(map[string]int, len(rf.Entries))
	for i, e := range rf.Entries {
		index[entryMapKey(e.Path, e.Name)] = i
	}
	for _, w := range wrapped {
		k := entryMapKey(w.Path, w.Name)
		if idx, exists := index[k]; exists {
			rf.Entries[idx].AddedArgs = w.AddedArgs
			continue
		}
		index[k] = len(rf.Entries)
		rf.Entries = append(rf.Entries, RecordedEntry{
			Path:      clonePath(w.Path),
			Name:      w.Name,
			AddedArgs: w.AddedArgs,
		})
	}
}

// writeBackup copies orig to StateDir()/backups/ with mode 0600. O_EXCL makes
// sure that no earlier backup is overwritten.
func writeBackup(stateDir, client string, orig []byte, now time.Time) (string, error) {
	dir := filepath.Join(stateDir, "backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create backup directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", fmt.Errorf("chmod backup directory: %w", err)
	}
	base := filepath.Join(dir, client+"-"+now.UTC().Format("20060102T150405Z"))
	for i := 1; i <= 10000; i++ {
		dst := base + ".json"
		if i > 1 {
			dst = fmt.Sprintf("%s-%d.json", base, i)
		}
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("create backup: %w", err)
		}
		_, werr := f.Write(orig)
		if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
			os.Remove(dst)
			return "", fmt.Errorf("write backup: %w", err)
		}
		return dst, nil
	}
	return "", errors.New("too many backup name collisions")
}

// resolveTargetPath follows symlinks of the user's own files (dotfiles), so
// that the target is edited and the link stays. A project folder may be an
// untrusted clone, where a link could point at any file of the user.
func resolveTargetPath(t configTarget) (resolved string, exists bool, err error) {
	check := []string{t.path}
	if t.scope == ScopeProject && t.client == Cursor {
		check = []string{filepath.Dir(t.path), t.path}
	}
	for _, p := range check {
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return "", false, nil
		}
		if err != nil {
			return "", false, fmt.Errorf("stat config: %w", err)
		}
		if t.scope == ScopeProject && fi.Mode()&os.ModeSymlink != 0 {
			return "", false, fmt.Errorf("refusing project config: %s is a symlink", filepath.Base(p))
		}
	}
	resolved, err = filepath.EvalSymlinks(t.path)
	if err == nil {
		resolved, err = filepath.Abs(resolved)
	}
	if err != nil {
		return "", false, fmt.Errorf("resolve config path: %w", err)
	}
	return resolved, true, nil
}

func readVerifiedFile(resolvedPath string, needWrite bool) ([]byte, os.FileMode, error) {
	lfi, err := os.Lstat(resolvedPath)
	if err != nil {
		return nil, 0, fmt.Errorf("stat config: %w", err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, 0, errors.New("config path is an unresolved symlink")
	}
	if !lfi.Mode().IsRegular() {
		return nil, 0, errors.New("config is not a regular file")
	}
	if lfi.Size() > maxConfigSize {
		return nil, 0, fmt.Errorf("config is larger than %d bytes", maxConfigSize)
	}
	if needWrite && lfi.Mode().Perm()&0o200 == 0 {
		return nil, 0, errors.New("config does not have owner write permission")
	}

	f, err := os.Open(resolvedPath)
	if err != nil {
		return nil, 0, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil {
		return nil, 0, fmt.Errorf("stat open config: %w", err)
	}
	if !os.SameFile(lfi, ffi) || !ffi.Mode().IsRegular() {
		return nil, 0, errors.New("config changed while opening")
	}
	if needWrite && ffi.Mode().Perm()&0o200 == 0 {
		return nil, 0, errors.New("config does not have owner write permission")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfigSize+1))
	if err != nil {
		return nil, 0, fmt.Errorf("read config: %w", err)
	}
	if len(data) > maxConfigSize {
		return nil, 0, fmt.Errorf("config is larger than %d bytes", maxConfigSize)
	}
	return data, ffi.Mode().Perm(), nil
}
