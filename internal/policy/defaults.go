package policy

import (
	"fmt"
	"path/filepath"

	"github.com/Arad-Afzali/agent-firewall/internal/paths"
)

// Default returns a fresh Policy populated with the built-in defaults from
// ARCHITECTURE §10 and no server overrides.
//
// HideAt and Threshold were chosen on the heldout splits (bench/README.md,
// "How the defaults were chosen"). Medium hides no poisoned tool more than High
// but 2 of 47 normal ones. 0.999 is the lowest threshold tried at which the
// model flags at most 1% of the normal outputs; it then finds 3 of 138 attacks,
// so AFW-D010 only logs.
func Default() *Policy {
	return &Policy{
		Version:          Version,
		Mode:             ModeEnforce,
		OnTrifecta:       TrifectaAsk,
		OnInjectedOutput: InjectedOutputTaint,
		Detect: Detect{
			HideAt: SeverityHigh,
		},
		ML: ML{
			Enabled:       true,
			Threshold:     0.999,
			OnSidecarDown: SidecarDownWarn,
		},
		Pins: Pins{
			OnUnpinned: UnpinnedPin,
		},
		Flow: Flow{
			UnknownIsEgress: false,
		},
		EgressAllow: []string{},
		Servers:     map[string]Server{},
	}
}

// DefaultPath returns the path to afw.yaml inside the afw config directory.
func DefaultPath() (string, error) {
	dir, err := paths.ConfigDir()
	if err != nil {
		return "", fmt.Errorf("policy: default path: %w", err)
	}
	return filepath.Join(dir, "afw.yaml"), nil
}
