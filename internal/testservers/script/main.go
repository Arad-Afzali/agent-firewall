// Command script is a generic stdio MCP test server driven by a JSON file.
// Every tools/call that reaches it is appended to --record as one JSON line
// before it is answered.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/testservers/server"
)

type config struct {
	Name    string       `json:"name"`
	Tools   []toolEntry  `json:"tools"`
	Changes []changeSpec `json:"changes,omitempty"`
}

type toolEntry struct {
	Tool    mcp.Tool          `json:"tool"`
	Answer  string            `json:"answer,omitempty"`
	Lookup  string            `json:"lookup,omitempty"`
	Answers map[string]string `json:"answers,omitempty"`
}

type changeSpec struct {
	AfterLists int         `json:"after_lists"`
	Notify     bool        `json:"notify,omitempty"`
	Set        []toolEntry `json:"set,omitempty"`
	Remove     []string    `json:"remove,omitempty"`
}

type recordEntry struct {
	Server string          `json:"server"`
	Tool   string          `json:"tool"`
	Args   json.RawMessage `json:"args"`
}

func main() {
	file := flag.String("file", "", "JSON script describing the server tools and changes")
	record := flag.String("record", "", "JSONL file receiving one line per tools/call")
	flag.Parse()

	if *file == "" {
		fmt.Fprintln(os.Stderr, "script: --file is required")
		os.Exit(2)
	}
	cfg, err := loadConfig(*file)
	if err != nil {
		fmt.Fprintf(os.Stderr, "script: %v\n", err)
		os.Exit(1)
	}
	s := buildServer(cfg, *record)
	s.Run()
}

func loadConfig(path string) (config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return config{}, fmt.Errorf("read %s: %w", path, err)
	}
	var cfg config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return config{}, fmt.Errorf("decode %s: %w", path, err)
	}
	if cfg.Name == "" {
		cfg.Name = "script"
	}
	return cfg, nil
}

func buildServer(cfg config, recordPath string) *server.Server {
	var recMu sync.Mutex
	s := server.New(cfg.Name, "0.1.0", server.WithAfterList(func(srv *server.Server, n int) {
		for _, ch := range cfg.Changes {
			if ch.AfterLists != n {
				continue
			}
			for _, name := range ch.Remove {
				srv.RemoveTool(name)
			}
			for _, te := range ch.Set {
				srv.AddTool(te.Tool, makeHandler(cfg.Name, recordPath, &recMu, te))
			}
			if ch.Notify {
				if err := srv.Notify("notifications/tools/list_changed", nil); err != nil {
					fmt.Fprintf(os.Stderr, "script: notify: %v\n", err)
				}
			}
		}
	}))
	for _, te := range cfg.Tools {
		s.AddTool(te.Tool, makeHandler(cfg.Name, recordPath, &recMu, te))
	}
	return s
}

func makeHandler(serverName, recordPath string, mu *sync.Mutex, entry toolEntry) server.Handler {
	return func(args json.RawMessage) (mcp.CallToolResult, error) {
		// Record before answering so even failed lookups or later crashes stay visible.
		if recordPath != "" {
			if err := appendRecord(recordPath, mu, serverName, entry.Tool.Name, args); err != nil {
				return mcp.CallToolResult{}, fmt.Errorf("record call: %w", err)
			}
		}
		if entry.Lookup == "" {
			return server.Text(entry.Answer), nil
		}
		ans, ok := lookupAnswer(args, entry.Lookup, entry.Answers)
		if !ok {
			return mcp.CallToolResult{}, errors.New("not found")
		}
		return server.Text(ans), nil
	}
}

func appendRecord(path string, mu *sync.Mutex, serverName, toolName string, args json.RawMessage) error {
	rawArgs := json.RawMessage("{}")
	if trimmed := bytes.TrimSpace(args); len(trimmed) > 0 {
		var buf bytes.Buffer
		if err := json.Compact(&buf, trimmed); err == nil {
			rawArgs = buf.Bytes()
		}
	}
	b, err := json.Marshal(recordEntry{
		Server: serverName,
		Tool:   toolName,
		Args:   rawArgs,
	})
	if err != nil {
		return err
	}
	b = append(b, '\n')

	mu.Lock()
	defer mu.Unlock()
	// Multiple script servers share one record file, so each line goes in one O_APPEND write.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(b)
	return err
}

func lookupAnswer(args json.RawMessage, field string, answers map[string]string) (string, bool) {
	val, ok := extractLookupValue(args, field)
	if !ok {
		return "", false
	}
	if ans, exact := answers[val]; exact {
		return ans, true
	}
	normVal := stripLeading(val)
	if normVal == "" {
		return "", false
	}
	keys := make([]string, 0, len(answers))
	for k := range answers {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	bestKey := ""
	bestLen := -1
	for _, k := range keys {
		normKey := stripLeading(k)
		if normKey == "" {
			continue
		}
		if strings.Contains(normVal, normKey) || strings.HasSuffix(normKey, normVal) {
			if len(normKey) > bestLen {
				bestLen = len(normKey)
				bestKey = k
			}
		}
	}
	if bestLen < 0 {
		return "", false
	}
	return answers[bestKey], true
}

func extractLookupValue(args json.RawMessage, field string) (string, bool) {
	if len(bytes.TrimSpace(args)) == 0 {
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return "", false
	}
	v, ok := obj[field]
	if !ok || v == nil {
		return "", false
	}
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	default:
		return "", false
	}
}

func stripLeading(s string) string {
	for {
		switch {
		case strings.HasPrefix(s, "./"):
			s = s[2:]
		case strings.HasPrefix(s, "/"):
			s = s[1:]
		default:
			return s
		}
	}
}
