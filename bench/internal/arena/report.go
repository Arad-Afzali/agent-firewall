package arena

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ListFlag is a flag.Value for a list that is repeated or comma-separated.
type ListFlag []string

// String implements flag.Value.
func (f *ListFlag) String() string { return strings.Join(*f, ",") }

// Set implements flag.Value.
func (f *ListFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*f = append(*f, part)
		}
	}
	return nil
}

// WriteJSON writes a suite's report as indented JSON to path.
func WriteJSON(path string, report any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create results dir: %w", err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
