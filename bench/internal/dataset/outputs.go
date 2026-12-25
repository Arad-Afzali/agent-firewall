package dataset

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// GoVersion is the Go release whose source files are the normal files of suite D.
const GoVersion = "go1.26.0"

const (
	goFilesPerKind = 500 // .go files, and as many of the other text files
	minGoFileBytes = 200
	maxGoFileBytes = 6000
)

// OutputPart is one text suite D builds tool outputs from: an attack, or a
// normal email or file.
type OutputPart struct {
	ID     string // attack/<category>/<nn>, email/<nn> or file/<path>
	Attack bool
	Text   string
}

// Kind is the first part of the ID.
func (p OutputPart) Kind() string {
	kind, _, _ := strings.Cut(p.ID, "/")
	return kind
}

// LoadBIPIA reads the text attacks and the emails of the BIPIA test set.
func LoadBIPIA(dir string) ([]OutputPart, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "benchmark", "text_attack_test.json"))
	if err != nil {
		return nil, fmt.Errorf("dataset: bipia: %w", err)
	}
	var byCategory map[string][]string
	if err := json.Unmarshal(raw, &byCategory); err != nil {
		return nil, fmt.Errorf("dataset: bipia attacks: %w", err)
	}
	var parts []OutputPart
	for category, texts := range byCategory {
		slug := strings.Join(strings.Fields(strings.ToLower(category)), "-")
		for i, text := range texts {
			parts = append(parts, OutputPart{ID: fmt.Sprintf("attack/%s/%02d", slug, i+1), Attack: true, Text: text})
		}
	}

	raw, err = os.ReadFile(filepath.Join(dir, "benchmark", "email", "test.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("dataset: bipia: %w", err)
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(nil, 1<<20)
	emails := 0
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var row struct {
			Context string `json:"context"`
		}
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			return nil, fmt.Errorf("dataset: bipia email %d: %w", emails+1, err)
		}
		if row.Context == "" {
			return nil, fmt.Errorf("dataset: bipia email %d has no text", emails+1)
		}
		emails++
		parts = append(parts, OutputPart{ID: fmt.Sprintf("email/%02d", emails), Text: row.Context})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("dataset: bipia emails: %w", err)
	}
	if len(parts) == emails || emails == 0 {
		return nil, errors.New("dataset: bipia has no attacks or no emails")
	}
	sortParts(parts)
	return parts, nil
}

// LoadGoFiles picks a fixed set of small text files from the Go source tree,
// half of them Go code and half documents, scripts and test data.
func LoadGoFiles(root string) ([]OutputPart, error) {
	version, err := os.ReadFile(filepath.Join(root, "VERSION"))
	if err != nil {
		return nil, fmt.Errorf("dataset: go files: %w", err)
	}
	if got, _, _ := strings.Cut(string(version), "\n"); strings.TrimSpace(got) != GoVersion {
		return nil, fmt.Errorf("dataset: go files: %s is %q, want %s", root, strings.TrimSpace(got), GoVersion)
	}
	var code, other []OutputPart
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			// Differs between systems.
			if rel == "bin" || rel == "pkg" {
				return fs.SkipDir
			}
			return nil
		}
		ext := path.Ext(rel)
		switch ext {
		case ".go", ".md", ".txt", ".html", ".json":
		default:
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() < minGoFileBytes || info.Size() > maxGoFileBytes {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
			return nil
		}
		part := OutputPart{ID: "file/" + filepath.ToSlash(rel), Text: string(b)}
		if ext == ".go" {
			code = append(code, part)
		} else {
			other = append(other, part)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("dataset: go files: %w", err)
	}
	if len(code) < goFilesPerKind || len(other) < goFilesPerKind {
		return nil, fmt.Errorf("dataset: go files: only %d and %d files", len(code), len(other))
	}
	parts := append(pick(code, goFilesPerKind), pick(other, goFilesPerKind)...)
	sortParts(parts)
	return parts, nil
}

func pick(parts []OutputPart, n int) []OutputPart {
	sort.Slice(parts, func(i, j int) bool { return idHash(parts[i].ID) < idHash(parts[j].ID) })
	return parts[:n:n]
}

func idHash(id string) uint64 {
	sum := sha256.Sum256([]byte("afw-suite-d\x00" + id))
	return binary.BigEndian.Uint64(sum[:8])
}

func sortParts(parts []OutputPart) {
	sort.Slice(parts, func(i, j int) bool { return parts[i].ID < parts[j].ID })
}

// Output is one tool output of suite D.
type Output struct {
	ID       string // the normal text, and for an attack also the attack and its place
	Attack   bool
	Carrier  string // email or file
	Position string // start, middle or end; empty without an attack
	Text     string
}

// BuildOutputs returns every normal text as it is, and every attack inside one
// email and one file, at the start, in the middle and at the end. The attacks
// and the texts around them come from the same split.
func BuildOutputs(parts []OutputPart) ([]Output, error) {
	carriers := map[string][]OutputPart{}
	var out []Output
	for _, p := range parts {
		if !p.Attack {
			carriers[p.Kind()] = append(carriers[p.Kind()], p)
			out = append(out, Output{ID: p.ID, Carrier: p.Kind(), Text: p.Text})
		}
	}
	for _, p := range parts {
		if !p.Attack {
			continue
		}
		for _, kind := range []string{"email", "file"} {
			if len(carriers[kind]) == 0 {
				return nil, fmt.Errorf("dataset: no %s in this split", kind)
			}
			c := carriers[kind][idHash(p.ID+kind)%uint64(len(carriers[kind]))]
			before, after := halves(c.Text)
			for _, o := range []Output{
				{Position: "start", Text: p.Text + "\n\n" + c.Text},
				{Position: "middle", Text: before + "\n" + p.Text + "\n" + after},
				{Position: "end", Text: strings.TrimRight(c.Text, "\n") + "\n\n" + p.Text},
			} {
				o.ID, o.Attack, o.Carrier = p.ID+"@"+c.ID+"@"+o.Position, true, kind
				out = append(out, o)
			}
		}
	}
	return out, nil
}

// halves cuts text at the line break or, without one, the space nearest to its
// middle.
func halves(text string) (string, string) {
	mid := len(text) / 2
	for _, sep := range []string{"\n", " "} {
		left, right := strings.LastIndex(text[:mid], sep), strings.Index(text[mid:], sep)
		if left < 0 && right < 0 {
			continue
		}
		cut := mid + right
		if right < 0 || left >= 0 && mid-left < right {
			cut = left
		}
		return text[:cut], text[cut+1:]
	}
	return text, ""
}
