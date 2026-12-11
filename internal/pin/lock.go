package pin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Arad-Afzali/agent-firewall/internal/paths"
)

// Version is the only lock file version this build reads or writes.
const Version = 1

// maxLockSize caps how much of the lock file is read.
const maxLockSize = 32 << 20

// ErrCorrupt wraps every failure to read the lock file: unreadable, not valid
// JSON, unknown keys, or a version other than Version. Callers fail closed on
// it and never overwrite the file.
var ErrCorrupt = errors.New("pin: lock file is corrupt or unreadable")

// ErrNoChange, returned by the function given to Update, ends the update
// without writing and makes Update return nil.
var ErrNoChange = errors.New("pin: no change")

// File is the content of afw.lock.
type File struct {
	Version int                `json:"version"`
	Servers map[string]*Server `json:"servers"`
}

// Server is the pinned state of one server name.
type Server struct {
	CommandSHA256 string            `json:"command_sha256"`
	PinnedAt      string            `json:"pinned_at"` // RFC 3339, UTC
	Tools         map[string]string `json:"tools"`     // name -> Hash
}

// DefaultPath returns afw.lock in the config directory.
func DefaultPath() (string, error) {
	dir, err := paths.ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "afw.lock"), nil
}

// CommandHash returns "sha256:<hex>" of the command and its arguments, encoded
// as a JSON array so that ["a b"] and ["a","b"] differ.
func CommandHash(cmd []string) string {
	b, _ := json.Marshal(append([]string{}, cmd...))
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func empty() *File { return &File{Version: Version, Servers: map[string]*Server{}} }

// Load reads the lock file. A missing file is an empty File. Any other
// problem returns an error that wraps ErrCorrupt.
func Load(path string) (*File, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return empty(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxLockSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %w", ErrCorrupt, path, err)
	}
	if len(b) > maxLockSize {
		return nil, fmt.Errorf("%w: %s is too large", ErrCorrupt, path)
	}
	return parse(b, path)
}

func parse(b []byte, path string) (*File, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var out File
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrCorrupt, path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: %s: data after the JSON object", ErrCorrupt, path)
	}
	if out.Version != Version {
		return nil, fmt.Errorf("%w: %s: version %d, want %d", ErrCorrupt, path, out.Version, Version)
	}
	if out.Servers == nil {
		out.Servers = map[string]*Server{}
	}
	for _, s := range out.Servers {
		if s == nil {
			return nil, fmt.Errorf("%w: %s: server entry is null", ErrCorrupt, path)
		}
		if s.Tools == nil {
			s.Tools = map[string]string{}
		}
	}
	return &out, nil
}

// Update changes the lock file under an exclusive lock: it reads the file
// again once it holds the lock, applies fn, and writes the result atomically
// with mode 0600. If the file cannot be parsed Update returns the error and
// leaves the file's bytes alone. If fn returns an error nothing is written;
// ErrNoChange is not reported.
func Update(path string, fn func(*File) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("pin: create directory: %w", err)
	}
	unlock, err := paths.Lock(path)
	if err != nil {
		return fmt.Errorf("pin: %w", err)
	}
	defer unlock()
	f, err := Load(path)
	if err != nil {
		return err
	}
	if err := fn(f); err != nil {
		if errors.Is(err, ErrNoChange) {
			return nil
		}
		return err
	}
	f.Version = Version
	if f.Servers == nil {
		f.Servers = map[string]*Server{}
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("pin: encode lock: %w", err)
	}
	if err := paths.WriteFileAtomic(path, append(b, '\n'), 0o600); err != nil {
		return fmt.Errorf("pin: write lock: %w", err)
	}
	return nil
}
