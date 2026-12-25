package detect

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

const (
	idMLInjection = "AFW-D010"

	// DefaultMLThreshold is the default score threshold for AFW-D010
	// (ARCHITECTURE sections 10 and 12).
	DefaultMLThreshold = 0.999
)

// MLScorer scores texts for prompt injection. *mlclient.Client implements this
// interface so internal/detect does not need to import internal/mlclient.
type MLScorer interface {
	Score(ctx context.Context, texts []string) ([]float64, error)
}

// OnSidecarDown controls what AFW-D010 does when the scoring sidecar cannot be
// reached (ARCHITECTURE section 10 and section 12).
type OnSidecarDown string

const (
	// SidecarWarn reports the outage once via OnDown and carries on with static
	// rules only.
	SidecarWarn OnSidecarDown = "warn"
	// SidecarDeny reports the outage once via OnDown and emits a High AFW-D010
	// finding so callers fail closed.
	SidecarDeny OnSidecarDown = "deny"
)

// MLConfig configures an AFW-D010 (ml-injection) detector.
type MLConfig struct {
	Scorer        MLScorer
	Threshold     float64       // 0 uses DefaultMLThreshold
	OnSidecarDown OnSidecarDown // "" uses SidecarWarn
	// OnDown is invoked at most once on the first scorer error so the caller
	// can log sidecar.down once and print a warning.
	OnDown func(err error)
}

// MLDetector implements AFW-D010 (ml-injection) using an MLScorer. It is safe
// for concurrent use.
type MLDetector struct {
	scorer        MLScorer
	threshold     float64
	onSidecarDown OnSidecarDown
	onDown        func(err error)

	downOnce sync.Once
	mu       sync.RWMutex
	downErr  error
}

// NewML validates cfg and returns an AFW-D010 detector.
func NewML(cfg MLConfig) (*MLDetector, error) {
	if cfg.Scorer == nil {
		return nil, errors.New("detect: AFW-D010 requires a non-nil MLScorer")
	}
	threshold := cfg.Threshold
	if threshold == 0 {
		threshold = DefaultMLThreshold
	}
	if math.IsNaN(threshold) || math.IsInf(threshold, 0) || threshold <= 0 || threshold > 1 {
		return nil, fmt.Errorf("detect: AFW-D010 threshold must be in (0, 1], got %v", cfg.Threshold)
	}
	onDown := cfg.OnSidecarDown
	if onDown == "" {
		onDown = SidecarWarn
	}
	if onDown != SidecarWarn && onDown != SidecarDeny {
		return nil, fmt.Errorf("detect: AFW-D010 on_sidecar_down must be %q or %q, got %q", SidecarWarn, SidecarDeny, cfg.OnSidecarDown)
	}
	return &MLDetector{
		scorer:        cfg.Scorer,
		threshold:     threshold,
		onSidecarDown: onDown,
		onDown:        cfg.OnDown,
	}, nil
}

// ID returns "AFW-D010".
func (*MLDetector) ID() string { return idMLInjection }

// Threshold returns the configured detection threshold.
func (d *MLDetector) Threshold() float64 { return d.threshold }

// OnSidecarDown returns the configured degraded-mode policy ("warn" or "deny").
func (d *MLDetector) OnSidecarDown() OnSidecarDown { return d.onSidecarDown }

// Down reports whether the scorer has failed at least once.
func (d *MLDetector) Down() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.downErr != nil
}

// DownErr returns the first error observed from the scorer, or nil.
func (d *MLDetector) DownErr() error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.downErr
}

// CheckTool walks every inspectable string in t, scores them in one batch, and
// emits a High AFW-D010 finding for each field whose score reaches Threshold.
func (d *MLDetector) CheckTool(server string, t mcp.Tool) []Finding {
	return d.CheckToolContext(context.Background(), server, t)
}

// CheckToolContext is CheckTool with a caller-supplied context.
func (d *MLDetector) CheckToolContext(ctx context.Context, server string, t mcp.Tool) []Finding {
	type item struct {
		field string
		text  string
	}
	var items []item
	WalkTool(t, func(field, text string) {
		for _, seg := range boundedSegments(text) {
			norm := strings.TrimSpace(Normalize(seg))
			if norm == "" {
				continue
			}
			items = append(items, item{field: field, text: norm})
		}
	})
	if len(items) == 0 {
		return nil
	}

	texts := make([]string, len(items))
	for i, it := range items {
		texts[i] = it.text
	}
	scores, err := d.scoreValidated(ctx, texts)
	if err != nil {
		return d.handleUnavailable(server, t.Name, items[0].field, err)
	}

	// Keep the highest score per field so segmented long fields emit at most
	// one finding, preserving WalkTool field order.
	var fieldOrder []string
	maxByField := make(map[string]float64)
	for i, it := range items {
		if prev, seen := maxByField[it.field]; !seen {
			fieldOrder = append(fieldOrder, it.field)
			maxByField[it.field] = scores[i]
		} else if scores[i] > prev {
			maxByField[it.field] = scores[i]
		}
	}

	var out []Finding
	for _, field := range fieldOrder {
		score := maxByField[field]
		if score >= d.threshold {
			out = append(out, d.scoreFinding(server, t.Name, field, score))
		}
	}
	return out
}

// CheckText scores a single tool output or field string and returns at most
// one High AFW-D010 finding when the score reaches Threshold.
func (d *MLDetector) CheckText(server, tool, field, text string) []Finding {
	return d.CheckTextContext(context.Background(), server, tool, field, text)
}

// CheckTextContext is CheckText with a caller-supplied context.
func (d *MLDetector) CheckTextContext(ctx context.Context, server, tool, field, text string) []Finding {
	var texts []string
	for _, seg := range boundedSegments(text) {
		norm := strings.TrimSpace(Normalize(seg))
		if norm != "" {
			texts = append(texts, norm)
		}
	}
	if len(texts) == 0 {
		return nil
	}

	scores, err := d.scoreValidated(ctx, texts)
	if err != nil {
		return d.handleUnavailable(server, tool, field, err)
	}

	best := scores[0]
	for _, s := range scores[1:] {
		if s > best {
			best = s
		}
	}
	if best >= d.threshold {
		return []Finding{d.scoreFinding(server, tool, field, best)}
	}
	return nil
}

func (d *MLDetector) scoreValidated(ctx context.Context, texts []string) ([]float64, error) {
	scores, err := d.scorer.Score(ctx, texts)
	if err != nil {
		return nil, err
	}
	if len(scores) != len(texts) {
		return nil, fmt.Errorf("detect: AFW-D010 scorer returned %d scores for %d texts", len(scores), len(texts))
	}
	for i, s := range scores {
		if math.IsNaN(s) || math.IsInf(s, 0) || s < 0 || s > 1 {
			return nil, fmt.Errorf("detect: AFW-D010 invalid score[%d]=%v", i, s)
		}
	}
	return scores, nil
}

func (d *MLDetector) scoreFinding(server, tool, field string, score float64) Finding {
	// Evidence records only the numeric score and threshold, never raw tool
	// outputs (ARCHITECTURE invariant 4, "no secrets at rest").
	return Finding{
		Rule:     idMLInjection,
		Severity: High,
		Server:   server,
		Tool:     tool,
		Field:    field,
		Message:  fmt.Sprintf("Prompt injection detected by ML scorer (score %.2f >= %.2f).", score, d.threshold),
		Evidence: SanitizeEvidence(fmt.Sprintf("score=%.4f threshold=%.2f", score, d.threshold)),
	}
}

func (d *MLDetector) handleUnavailable(server, tool, field string, err error) []Finding {
	d.downOnce.Do(func() {
		d.mu.Lock()
		d.downErr = err
		d.mu.Unlock()
		if d.onDown != nil {
			d.onDown(err)
		}
	})
	if d.onSidecarDown != SidecarDeny {
		return nil
	}
	if field == "" {
		field = "description"
	}
	return []Finding{{
		Rule:     idMLInjection,
		Severity: High,
		Server:   server,
		Tool:     tool,
		Field:    field,
		Message:  "ML scoring sidecar unavailable (on_sidecar_down=deny).",
		Evidence: SanitizeEvidence("sidecar unavailable"),
	}}
}
