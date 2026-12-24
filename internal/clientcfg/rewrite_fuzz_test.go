package clientcfg

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func FuzzWrapUnwrap(f *testing.F) {
	for _, name := range []string{"claude.json", "desktop.json", "cursor-user.json", "cursor-project.json", "mcp.json", "malformed.json"} {
		if b, err := os.ReadFile(filepath.Join("testdata", name)); err == nil {
			f.Add(b)
		}
	}
	seeds := []string{
		`{}`,
		`{"mcpServers":{}}`,
		`{"mcpServers":{"a":{"command":"npx"}}}`,
		`{"mcpServers":{"a":{"command":"npx","args":[]}}}`,
		`{"mcpServers":{"a":{"command":"npx","args":[ ]}}}`,
		`{"mcpServers":{"--":{"command":"--","args":["--"]}}}`,
		`{"mcpServers":{"a":{"args":["-y"],"command":"npx"}}}`,
		`{"mcpServers":{"a":{"command":"afw","args":["proxy","--"]}}}`,
		`{"mcpServers":{"a":{"command":"afw","args":["proxy","--name","a","--","npx"]}}}`,
		`{"mcpServers":{"\u0061":{"\u0063ommand":"\u0062","\u0061rgs":["x"]}}}`,
		`{"projects":{"/p":{"mcpServers":{"s":{"command":"c"}}}}}`,
		`{"mcpServers":{"a":{"command":"x"},"a":{"command":"y"}}}`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		for _, incProj := range []bool{false, true} {
			res, err := Wrap(data, "/usr/local/bin/afw", incProj)
			if err != nil || !res.Changed {
				continue
			}
			if !json.Valid(res.Data) {
				t.Fatalf("Wrap produced invalid JSON for input %q: %q", data, res.Data)
			}
			rec := wrappedRecordedEntries(res.Entries)
			un, err := Unwrap(res.Data, incProj, rec, false)
			if err != nil {
				t.Fatalf("Unwrap failed on Wrap output: %v\ninput: %q\nwrapped: %q", err, data, res.Data)
			}
			if !bytes.Equal(un.Data, data) {
				t.Fatalf("Unwrap did not restore original bytes\ninput:   %q\nwrapped: %q\nunwrap:  %q", data, res.Data, un.Data)
			}
		}
	})
}
