package policy

import (
	"fmt"
	"path/filepath"

	"github.com/Arad-Afzali/agent-firewall/internal/paths"
)

// Default returns a fresh Policy populated with the built-in defaults from
// ARCHITECTURE §10 and no server overrides.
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
			Threshold:     0.9,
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
