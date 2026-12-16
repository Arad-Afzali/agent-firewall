package scan

import (
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/mlclient"
)

// MLOptions configures optional ML detection (AFW-D010) and its degraded mode
// for afw scan (ARCHITECTURE section 12).
type MLOptions struct {
	// Client scores texts via afw-sidecar. When nil and Disabled is false,
	// MLDetector creates mlclient.NewDefault() using the section 3 socket path.
	Client        detect.MLScorer
	Disabled      bool
	Threshold     float64              // 0 uses detect.DefaultMLThreshold (0.9)
	OnSidecarDown detect.OnSidecarDown // "" uses detect.SidecarWarn
	Audit         *audit.Logger        // nil discards
	Stderr        io.Writer            // warnings; nil discards
}

// MLDetector builds an AFW-D010 detector wired with scan's degraded-mode
// handling, plus a cleanup function that closes any default mlclient it
// created. When ML is disabled (or the runtime socket path cannot be resolved
// under on_sidecar_down=warn), it returns (nil, noopClose, nil).
func MLDetector(opts MLOptions) (*detect.MLDetector, func() error, error) {
	noop := func() error { return nil }
	if opts.Disabled {
		return nil, noop, nil
	}
	if opts.Audit == nil {
		opts.Audit = audit.Discard
	}
	if opts.Stderr == nil {
		opts.Stderr = io.Discard
	}
	onDownPolicy := opts.OnSidecarDown
	if onDownPolicy == "" {
		onDownPolicy = detect.SidecarWarn
	}
	session := strconv.Itoa(os.Getpid())

	reportDown := func(err error) {
		action := "continuing with static rules only"
		if onDownPolicy == detect.SidecarDeny {
			action = "failing closed (on_sidecar_down=deny)"
		}
		detail := fmt.Sprintf("%s: %s", action, Sanitize(err.Error(), 200))
		if logErr := opts.Audit.Log(audit.Event{
			Session: session,
			Event:   "sidecar.down",
			Rule:    "AFW-D010",
			Detail:  detail,
		}); logErr != nil {
			fmt.Fprintf(opts.Stderr, "afw: audit: %v\n", logErr)
		}
		fmt.Fprintf(opts.Stderr, "afw scan: warning: scoring sidecar unavailable, %s\n", action)
	}

	scorer := opts.Client
	closeFn := noop
	if scorer == nil {
		c, err := mlclient.NewDefault()
		if err != nil {
			reportDown(err)
			if onDownPolicy == detect.SidecarDeny {
				return nil, noop, fmt.Errorf("scan: %w", err)
			}
			return nil, noop, nil
		}
		scorer = c
		closeFn = c.Close
	}

	det, err := detect.NewML(detect.MLConfig{
		Scorer:        scorer,
		Threshold:     opts.Threshold,
		OnSidecarDown: onDownPolicy,
		OnDown:        reportDown,
	})
	if err != nil {
		_ = closeFn()
		return nil, noop, err
	}
	return det, closeFn, nil
}

// CheckWithML runs static detectors plus an optional AFW-D010 detector built
// from opts across every tool in results. When the sidecar is unavailable and
// opts.OnSidecarDown is warn (the default), sidecar.down is logged once, one
// warning is written to opts.Stderr, and the static detectors still run.
func CheckWithML(results []Result, static []detect.Detector, opts MLOptions) ([]detect.Finding, error) {
	det, closeFn, err := MLDetector(opts)
	if err != nil {
		return nil, err
	}
	defer closeFn()

	detectors := make([]detect.Detector, 0, len(static)+1)
	detectors = append(detectors, static...)
	if det != nil {
		detectors = append(detectors, det)
	}

	var findings []detect.Finding
	for _, r := range results {
		if r.Status != StatusOK {
			continue
		}
		for _, t := range r.Tools {
			findings = append(findings, detect.CheckTool(detectors, r.Server.Name, t)...)
		}
	}
	return findings, nil
}
