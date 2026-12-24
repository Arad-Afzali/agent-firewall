// Package policy loads and validates afw.yaml (ARCHITECTURE §10).
package policy

// Version is the only policy schema version supported by this build.
const Version = 1

// Mode controls whether the firewall blocks violations or only logs them.
type Mode string

const (
	ModeEnforce Mode = "enforce"
	ModeMonitor Mode = "monitor"
)

// TrifectaAction controls what happens when an egress tool is called in a
// session that has seen both untrusted content and private data.
type TrifectaAction string

const (
	TrifectaAsk   TrifectaAction = "ask"
	TrifectaDeny  TrifectaAction = "deny"
	TrifectaAllow TrifectaAction = "allow"
)

// InjectedOutputAction controls how the proxy handles a tool output that trips
// an injection detector.
type InjectedOutputAction string

const (
	InjectedOutputTaint InjectedOutputAction = "taint"
	InjectedOutputBlock InjectedOutputAction = "block"
)

// Severity is the lowercase severity name used for detect.hide_at.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// SidecarDownAction controls what happens when the ML sidecar is unreachable.
type SidecarDownAction string

const (
	SidecarDownWarn SidecarDownAction = "warn"
	SidecarDownDeny SidecarDownAction = "deny"
)

// UnpinnedAction controls how the proxy handles tools not yet in afw.lock.
type UnpinnedAction string

const (
	UnpinnedPin  UnpinnedAction = "pin"
	UnpinnedHide UnpinnedAction = "hide"
)

// Flow label strings accepted in servers.<name>.labels.<tool>.
const (
	LabelSourceUntrusted = "source:untrusted"
	LabelDataPrivate     = "data:private"
	LabelSinkEgress      = "sink:egress"
)

var (
	validModes                 = []string{string(ModeEnforce), string(ModeMonitor)}
	validTrifectaActions       = []string{string(TrifectaAsk), string(TrifectaDeny), string(TrifectaAllow)}
	validInjectedOutputActions = []string{string(InjectedOutputTaint), string(InjectedOutputBlock)}
	validSeverities            = []string{string(SeverityInfo), string(SeverityLow), string(SeverityMedium), string(SeverityHigh), string(SeverityCritical)}
	validSidecarDownActions    = []string{string(SidecarDownWarn), string(SidecarDownDeny)}
	validUnpinnedActions       = []string{string(UnpinnedPin), string(UnpinnedHide)}
	validLabels                = []string{LabelSourceUntrusted, LabelDataPrivate, LabelSinkEgress}
)

// Policy holds the validated settings from afw.yaml.
type Policy struct {
	Version          int
	Mode             Mode
	OnTrifecta       TrifectaAction
	OnInjectedOutput InjectedOutputAction
	Detect           Detect
	ML               ML
	Pins             Pins
	Flow             Flow
	EgressAllow      []string
	Servers          map[string]Server
}

// Detect configures static detector thresholds.
type Detect struct {
	HideAt Severity
}

// ML configures the optional prompt-injection scoring sidecar.
type ML struct {
	Enabled       bool
	Threshold     float64
	OnSidecarDown SidecarDownAction
}

// Pins configures tool-definition pinning behavior.
type Pins struct {
	OnUnpinned UnpinnedAction
}

// Flow configures fallback behavior for tools with no known labels.
type Flow struct {
	UnknownIsEgress bool
}

// Server holds per-server overrides for filesystem roots, tool labels, and
// resource/prompt labels. A nil Roots slice disables the root check; a present
// tool key in Labels with an empty slice means the tool explicitly has no
// labels. A nil Resources or Prompts slice means the key was absent and
// defaults apply; an empty non-nil slice means explicitly no labels.
type Server struct {
	Roots     []string
	Labels    map[string][]string
	Resources []string
	Prompts   []string
}
