package flow

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/paths"
)

const (
	maxApprovalBytes   = 64 << 10
	approvalRequestTTL = time.Hour
	approvalUseTTL     = 10 * time.Minute
	maxApprovalRecords = 200
)

var (
	validApprovalID = regexp.MustCompile(`^[0-9a-f]{6,64}$`)
	validFullHash   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Approvals stores pending and approved one-time tool-call overrides on disk.
type Approvals struct {
	dir string
	now func() time.Time
}

// Request is one approval record stored as <id>.json.
type Request struct {
	ID       string    `json:"id"`
	Hash     string    `json:"hash"`
	Server   string    `json:"server"`
	Tool     string    `json:"tool"`
	Reason   string    `json:"reason"`
	Rules    []string  `json:"rules"`
	Created  time.Time `json:"created"`
	Approved time.Time `json:"approved"` // zero until approved
}

// NewApprovals returns an Approvals store rooted at dir.
func NewApprovals(dir string) (*Approvals, error) {
	if dir == "" {
		return nil, errors.New("flow: approvals store needs a folder")
	}
	return &Approvals{dir: dir, now: time.Now}, nil
}

// ApprovalsDir returns allow/ inside the afw state directory (mode 0700).
func ApprovalsDir() (string, error) {
	state, err := paths.StateDir()
	if err != nil {
		return "", fmt.Errorf("flow: approvals folder: %w", err)
	}
	dir := filepath.Join(state, "allow")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("flow: approvals folder: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", fmt.Errorf("flow: approvals folder: %w", err)
	}
	return dir, nil
}

// callHash binds an approval to one session, server, tool, canonical argument
// hash, and exact set of failing rules.
func callHash(session string, c Call, rules []string) string {
	parts := append([]string{session, c.Server, c.Tool.Name, audit.HashArgs(c.Args)}, rules...)
	b, _ := json.Marshal(parts)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Ask records a pending approval request for c and returns its short ID.
func (a *Approvals) Ask(session string, c Call, v Verdict) (string, error) {
	return a.record(session, c, v, false)
}

// ApproveCall records an approval for exactly this call, for a user who was
// shown the call itself and not only its id.
func (a *Approvals) ApproveCall(session string, c Call, v Verdict) error {
	_, err := a.record(session, c, v, true)
	return err
}

// Revoke deletes the record of exactly this call, approved or not.
func (a *Approvals) Revoke(session string, c Call, v Verdict) error {
	unlock, err := a.lock()
	if err != nil {
		return err
	}
	defer unlock()
	hash := callHash(session, c, v.Rules)
	records, _, err := a.scanAndPrune(a.currentTime())
	if err != nil {
		return err
	}
	for _, rec := range records {
		if rec.Hash == hash {
			if err := os.Remove(filepath.Join(a.dir, rec.ID+".json")); err != nil {
				return fmt.Errorf("flow: revoke approval %s: %w", rec.ID, err)
			}
		}
	}
	return nil
}

func (a *Approvals) record(session string, c Call, v Verdict, approve bool) (string, error) {
	unlock, err := a.lock()
	if err != nil {
		return "", err
	}
	defer unlock()

	now, hash := a.currentTime(), callHash(session, c, v.Rules)
	records, occupied, err := a.scanAndPrune(now)
	if err != nil {
		return "", err
	}
	// Same call again: refresh Created without changing ID or Approved.
	for _, rec := range records {
		if rec.Hash == hash {
			rec.Created = now
			if approve {
				rec.Approved = now
			}
			return rec.ID, a.writeRecord(rec)
		}
	}
	id := ""
	for n := 6; n <= len(hash) && id == ""; n += 2 {
		if !occupied[hash[:n]] {
			id = hash[:n]
		}
	}
	if id == "" {
		return "", errors.New("flow: no free approval id available")
	}
	// Do not drop an old record for the new one: a flood of denied calls could
	// push out the call the user is reading about and take over its id.
	if len(records) >= maxApprovalRecords {
		return "", errors.New("flow: too many calls wait for approval")
	}
	rec := Request{
		ID: id, Hash: hash, Server: cutField(c.Server), Tool: cutField(c.Tool.Name),
		Reason: v.Reason, Rules: slices.Clone(v.Rules), Created: now,
	}
	if approve {
		rec.Approved = now
	}
	return id, a.writeRecord(rec)
}

// Get returns the unexpired Request for id.
func (a *Approvals) Get(id string) (Request, error) {
	req, unlock, err := a.loadForID(id, a.currentTime())
	if err == nil {
		defer unlock()
	}
	return req, err
}

// Approve approves req, which must come from Get: if the id now names another
// call than the one the user was shown, it is an error.
func (a *Approvals) Approve(req Request) error {
	now := a.currentTime()
	current, unlock, err := a.loadForID(req.ID, now)
	if err != nil {
		return err
	}
	defer unlock()
	if current.Hash != req.Hash {
		return fmt.Errorf("flow: approval %s now names another call", req.ID)
	}
	current.Approved = now
	return a.writeRecord(current)
}

// Take consumes a valid approval for this exact call, deleting the record
// before returning true so concurrent callers cannot reuse one approval.
func (a *Approvals) Take(session string, c Call, v Verdict) (bool, error) {
	unlock, err := a.lock()
	if err != nil {
		return false, err
	}
	defer unlock()

	now, hash := a.currentTime(), callHash(session, c, v.Rules)
	entries, err := os.ReadDir(a.dir)
	if err != nil {
		return false, fmt.Errorf("flow: read approvals folder: %w", err)
	}
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !entry.Type().IsRegular() || !validApprovalID.MatchString(id) || !strings.HasPrefix(hash, id) {
			continue
		}
		path := filepath.Join(a.dir, entry.Name())
		req, err := readApproval(path, id)
		if err != nil || req.Hash != hash || req.Approved.IsZero() ||
			req.Approved.After(now) || now.Sub(req.Approved) > approvalUseTTL {
			continue
		}
		if err := os.Remove(path); err != nil {
			return false, fmt.Errorf("flow: remove approval %s: %w", id, err)
		}
		return true, nil
	}
	return false, nil
}

func (a *Approvals) loadForID(id string, now time.Time) (Request, func() error, error) {
	if !validApprovalID.MatchString(id) {
		return Request{}, nil, fmt.Errorf("flow: invalid approval id %q", id)
	}
	unlock, err := a.lock()
	if err != nil {
		return Request{}, nil, err
	}
	req, err := readApproval(filepath.Join(a.dir, id+".json"), id)
	if err == nil && now.Sub(req.Created) > approvalRequestTTL {
		err = fmt.Errorf("flow: approval %s has expired", id)
	}
	if err != nil {
		_ = unlock()
		return Request{}, nil, err
	}
	return req, unlock, nil
}

func (a *Approvals) currentTime() time.Time {
	return a.now().UTC().Round(0)
}

func (a *Approvals) lock() (func() error, error) {
	if err := os.MkdirAll(a.dir, 0o700); err != nil {
		return nil, fmt.Errorf("flow: create approvals folder: %w", err)
	}
	return paths.Lock(filepath.Join(a.dir, ".allow"))
}

func (a *Approvals) scanAndPrune(now time.Time) ([]Request, map[string]bool, error) {
	entries, err := os.ReadDir(a.dir)
	if err != nil {
		return nil, nil, fmt.Errorf("flow: read approvals folder: %w", err)
	}
	var valid []Request
	occupied := make(map[string]bool)
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !entry.Type().IsRegular() || !validApprovalID.MatchString(id) {
			continue
		}
		path := filepath.Join(a.dir, entry.Name())
		req, err := readApproval(path, id)
		if err != nil {
			occupied[id] = true // reserve damaged IDs so other calls pick a longer prefix
		} else if now.Sub(req.Created) > approvalRequestTTL {
			_ = os.Remove(path)
		} else {
			valid = append(valid, req)
			occupied[id] = true
		}
	}
	return valid, occupied, nil
}

func (a *Approvals) writeRecord(rec Request) error {
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("flow: encode approval %s: %w", rec.ID, err)
	}
	return paths.WriteFileAtomic(filepath.Join(a.dir, rec.ID+".json"), append(b, '\n'), 0o600)
}

func readApproval(path, id string) (Request, error) {
	f, err := os.Open(path)
	if err != nil {
		return Request{}, fmt.Errorf("flow: read approval %s: %w", id, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxApprovalBytes+1))
	if err != nil {
		return Request{}, fmt.Errorf("flow: read approval %s: %w", id, err)
	}
	if len(b) > maxApprovalBytes {
		return Request{}, fmt.Errorf("flow: approval %s exceeds %d bytes", id, maxApprovalBytes)
	}
	var req Request
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return Request{}, fmt.Errorf("flow: parse approval %s: %w", id, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) ||
		req.ID != id || !validFullHash.MatchString(req.Hash) || !strings.HasPrefix(req.Hash, id) || req.Created.IsZero() {
		return Request{}, fmt.Errorf("flow: approval %s is invalid", id)
	}
	return req, nil
}
