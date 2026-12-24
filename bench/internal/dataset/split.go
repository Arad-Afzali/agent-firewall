package dataset

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
)

// Split holds sorted sample IDs for the heldout (tuning) and test (release) splits.
type Split struct {
	Seed    string
	Ratio   float64
	Heldout []string
	Test    []string
}

// BuildSplit partitions samples into heldout (~ratio) and test (~1-ratio) with
// a deterministic hash ordering derived from seed.
//
// Samples are partitioned separately for poisoned and benign labels, and all
// samples sharing a GroupKey stay in the same split so framing variants of the
// same poisoned tool never leak across heldout and test.
func BuildSplit(samples []Sample, seed string, heldoutRatio float64) (Split, error) {
	if heldoutRatio <= 0 || heldoutRatio >= 1 {
		return Split{}, fmt.Errorf("dataset: heldout ratio must be in (0, 1), got %v", heldoutRatio)
	}
	if seed == "" {
		return Split{}, fmt.Errorf("dataset: split seed must be non-empty")
	}

	var pos, neg []Sample
	seen := make(map[string]struct{}, len(samples))
	for _, s := range samples {
		if s.ID == "" {
			return Split{}, fmt.Errorf("dataset: sample has empty ID")
		}
		if _, dup := seen[s.ID]; dup {
			return Split{}, fmt.Errorf("dataset: duplicate sample ID %q", s.ID)
		}
		seen[s.ID] = struct{}{}
		if s.Label {
			pos = append(pos, s)
		} else {
			neg = append(neg, s)
		}
	}

	posH, posT := splitByGroup(pos, seed, heldoutRatio)
	negH, negT := splitByGroup(neg, seed, heldoutRatio)

	heldout := append(posH, negH...)
	test := append(posT, negT...)
	sort.Strings(heldout)
	sort.Strings(test)

	return Split{
		Seed:    seed,
		Ratio:   heldoutRatio,
		Heldout: heldout,
		Test:    test,
	}, nil
}

type sampleGroup struct {
	key  string
	hash [32]byte
	ids  []string
}

func splitByGroup(samples []Sample, seed string, heldoutRatio float64) (heldout, test []string) {
	if len(samples) == 0 {
		return nil, nil
	}
	byKey := make(map[string]*sampleGroup)
	for _, s := range samples {
		gk := s.GroupKey
		if gk == "" {
			gk = s.ID
		}
		g, ok := byKey[gk]
		if !ok {
			g = &sampleGroup{
				key:  gk,
				hash: sha256.Sum256([]byte(seed + "\x00" + gk)),
			}
			byKey[gk] = g
		}
		g.ids = append(g.ids, s.ID)
	}

	groups := make([]*sampleGroup, 0, len(byKey))
	for _, g := range byKey {
		sort.Strings(g.ids)
		groups = append(groups, g)
	}
	sort.Slice(groups, func(i, j int) bool {
		if cmp := bytes.Compare(groups[i].hash[:], groups[j].hash[:]); cmp != 0 {
			return cmp < 0
		}
		return groups[i].key < groups[j].key
	})

	target := int(math.Round(float64(len(samples)) * heldoutRatio))
	if target < 1 && len(groups) > 1 {
		target = 1
	}

	for i, g := range groups {
		// Always leave at least one group for test when multiple groups exist.
		if len(heldout) < target && i < len(groups)-1 {
			heldout = append(heldout, g.ids...)
		} else {
			test = append(test, g.ids...)
		}
	}
	return heldout, test
}

// WriteIDList writes a Suite A split ID list with metadata header comments.
func WriteIDList(path string, splitName, seed string, ids []string) error {
	return WriteSuiteIDList(path, "suite-a", splitName, seed, ids)
}

// WriteSuiteIDList writes a split ID list for suite with metadata header comments.
func WriteSuiteIDList(path, suite, splitName, seed string, ids []string) error {
	sorted := make([]string, len(ids))
	copy(sorted, ids)
	sort.Strings(sorted)

	var body strings.Builder
	for _, id := range sorted {
		body.WriteString(id)
		body.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(body.String()))

	var out strings.Builder
	fmt.Fprintf(&out, "# %s %s split\n", suite, splitName)
	fmt.Fprintf(&out, "# seed: %s\n", seed)
	fmt.Fprintf(&out, "# count: %d\n", len(sorted))
	fmt.Fprintf(&out, "# sha256: %s\n", hex.EncodeToString(sum[:]))
	out.WriteString(body.String())

	if err := os.WriteFile(path, []byte(out.String()), 0o644); err != nil {
		return fmt.Errorf("dataset: write split %s: %w", path, err)
	}
	return nil
}

// ReadIDList reads non-empty, non-comment IDs from a split file.
func ReadIDList(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("dataset: open split %s: %w", path, err)
	}
	defer f.Close()

	var ids []string
	seen := make(map[string]struct{})
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, dup := seen[line]; dup {
			return nil, fmt.Errorf("dataset: duplicate ID %q in %s", line, path)
		}
		seen[line] = struct{}{}
		ids = append(ids, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("dataset: scan split %s: %w", path, err)
	}
	return ids, nil
}
