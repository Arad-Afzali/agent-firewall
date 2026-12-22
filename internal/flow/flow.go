// Package flow decides whether a tool call may go ahead, from what the tool
// can do and what the session has already seen (ARCHITECTURE §8).
package flow

import (
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/policy"
)

// Label says what a tool can do with data.
type Label string

const (
	// SourceUntrusted marks tools that return text an outsider can write.
	SourceUntrusted Label = policy.LabelSourceUntrusted
	// DataPrivate marks tools that return the user's private data.
	DataPrivate Label = policy.LabelDataPrivate
	// SinkEgress marks tools that can send data where others can read it.
	SinkEgress Label = policy.LabelSinkEgress
)

// Event records which tool raised a session flag. It never holds arguments or
// outputs (ARCHITECTURE §16 item 4).
type Event struct {
	Time   time.Time `json:"time"`
	Server string    `json:"server"`
	Tool   string    `json:"tool"`
	Rule   string    `json:"rule,omitempty"` // the detector, when a finding raised it
}

// State is what one client session has seen so far.
type State struct {
	Tainted   bool    `json:"tainted"` // untrusted content seen
	Private   bool    `json:"private"` // private data seen
	TaintedBy []Event `json:"tainted_by,omitempty"`
	PrivateBy []Event `json:"private_by,omitempty"`
}
