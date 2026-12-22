package flow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Arad-Afzali/agent-firewall/internal/paths"
)

const (
	maxSessionBytes = 1 << 20
	maxEvents       = 100 // per flag; the first causes are the useful ones
	maxEventField   = 200 // bytes; server and tool names come from the server
)

// Store keeps the flags of one client session, shared by all its proxies.
// An error means the state is not known: the caller must fail closed.
type Store interface {
	Load(ctx context.Context) (State, error)
	Mark(ctx context.Context, label Label, ev Event) (State, error)
}

// FileStore is a Store in a JSON file. It also remembers every flag it has
// seen, so a file that is deleted or put back cannot lower one.
type FileStore struct {
	path string

	mu   sync.Mutex
	seen State
}

// NewFileStore returns the store for the session key (see SessionKey) in dir.
func NewFileStore(dir, key string) (*FileStore, error) {
	if dir == "" { // would put the file in the current folder
		return nil, errors.New("flow: session store needs a folder")
	}
	if !validKey.MatchString(key) {
		return nil, fmt.Errorf("flow: invalid session key %q", key)
	}
	return &FileStore{path: filepath.Join(dir, key+".json")}, nil
}

// Load returns the current state. A missing file is an empty state; a damaged
// one is an error.
func (s *FileStore) Load(ctx context.Context) (State, error) {
	if err := ctx.Err(); err != nil {
		return State{}, fmt.Errorf("flow: load session: %w", err)
	}
	disk, err := readSession(s.path)
	if err != nil {
		return State{}, err
	}
	state := s.addFromDisk(disk)
	if state.equal(disk) {
		return state, nil
	}
	// The file has lost something this store has seen: put it back, since the
	// other proxies of the session only see the file.
	return s.sync(ctx)
}

// Mark raises the flag for label, which must be SourceUntrusted or DataPrivate,
// and records ev as its cause. The flag is up in this store even when Mark
// returns an error.
func (s *FileStore) Mark(ctx context.Context, label Label, ev Event) (State, error) {
	events := []Event{cleanEvent(ev)}
	var raised State
	switch label {
	case SourceUntrusted:
		raised = State{Tainted: true, TaintedBy: events}
	case DataPrivate:
		raised = State{Private: true, PrivateBy: events}
	default:
		return State{}, fmt.Errorf("flow: mark session: label %q has no flag", label)
	}
	// Before anything that can fail: the agent may already have the data.
	s.mu.Lock()
	s.seen = merge(s.seen, raised)
	s.mu.Unlock()
	return s.sync(ctx)
}

// sync brings the file and the store to the union of both, under the lock.
func (s *FileStore) sync(ctx context.Context) (State, error) {
	if err := ctx.Err(); err != nil {
		return State{}, fmt.Errorf("flow: update session: %w", err)
	}
	unlock, err := lockSessions(filepath.Dir(s.path))
	if err != nil {
		return State{}, err
	}
	defer unlock()
	// Waiting for the lock may have taken a while.
	if err := ctx.Err(); err != nil {
		return State{}, fmt.Errorf("flow: update session: %w", err)
	}

	disk, err := readSession(s.path)
	if err != nil {
		return State{}, err
	}
	state := s.addFromDisk(disk)
	if state.equal(disk) {
		return state, nil
	}
	b, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return State{}, fmt.Errorf("flow: encode session: %w", err)
	}
	if err := paths.WriteFileAtomic(s.path, append(b, '\n'), 0o600); err != nil {
		return State{}, fmt.Errorf("flow: write session: %w", err)
	}
	return state, nil
}

// addFromDisk merges the file's state into the store and returns the result.
// The file's events go first, so all proxies agree on the order.
func (s *FileStore) addFromDisk(disk State) State {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = merge(disk, s.seen)
	return s.seen.clone()
}

// lockSessions locks the whole folder. A lock file per session would have to be
// deleted with the session, and then two processes could each hold "the" lock
// on a different file.
func lockSessions(dir string) (func() error, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("flow: create sessions folder: %w", err)
	}
	unlock, err := paths.Lock(filepath.Join(dir, ".sessions"))
	if err != nil {
		return nil, fmt.Errorf("flow: lock sessions: %w", err)
	}
	return unlock, nil
}

func readSession(path string) (State, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, fmt.Errorf("flow: read session: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSessionBytes+1))
	if err != nil {
		return State{}, fmt.Errorf("flow: read session: %w", err)
	}
	if len(b) > maxSessionBytes {
		return State{}, fmt.Errorf("flow: session %s is larger than %d bytes", path, maxSessionBytes)
	}

	var state State
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&state); err != nil {
		return State{}, fmt.Errorf("flow: parse session %s: %w", path, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return State{}, fmt.Errorf("flow: parse session %s: data after the end", path)
	}
	// A file is only written once a flag is up, and always with the cause. A
	// file that says otherwise is damaged, not a clean session.
	if state.Tainted != (len(state.TaintedBy) > 0) || state.Private != (len(state.PrivateBy) > 0) ||
		!state.Tainted && !state.Private {
		return State{}, fmt.Errorf("flow: session %s: flags and events do not match", path)
	}
	return state, nil
}

// cleanEvent makes ev safe to store and equal to itself after a round trip
// through JSON.
func cleanEvent(ev Event) Event {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	ev.Time = ev.Time.UTC().Round(0) // Round drops the monotonic clock
	ev.Server = cutField(ev.Server)
	ev.Tool = cutField(ev.Tool)
	ev.Rule = cutField(ev.Rule)
	return ev
}

func cutField(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= maxEventField {
		return s
	}
	end := maxEventField
	for !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func merge(a, b State) State {
	return State{
		Tainted:   a.Tainted || b.Tainted,
		Private:   a.Private || b.Private,
		TaintedBy: mergeEvents(a.TaintedBy, b.TaintedBy),
		PrivateBy: mergeEvents(a.PrivateBy, b.PrivateBy),
	}
}

// mergeEvents returns the events of a, then those of b, once per cause.
func mergeEvents(a, b []Event) []Event {
	var out []Event
	for _, ev := range slices.Concat(a, b) {
		sameCause := func(o Event) bool {
			return o.Server == ev.Server && o.Tool == ev.Tool && o.Rule == ev.Rule
		}
		if len(out) < maxEvents && !slices.ContainsFunc(out, sameCause) {
			out = append(out, ev)
		}
	}
	return out
}

func (s State) equal(o State) bool {
	return s.Tainted == o.Tainted && s.Private == o.Private &&
		slices.Equal(s.TaintedBy, o.TaintedBy) && slices.Equal(s.PrivateBy, o.PrivateBy)
}

func (s State) clone() State {
	s.TaintedBy = slices.Clone(s.TaintedBy)
	s.PrivateBy = slices.Clone(s.PrivateBy)
	return s
}
