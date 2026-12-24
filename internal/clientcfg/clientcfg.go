// Package clientcfg finds and reads the MCP server lists of Claude Code,
// Claude Desktop and Cursor.
package clientcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Client names as shown to the user and accepted by --client.
const (
	ClaudeCode    = "claude-code"
	ClaudeDesktop = "claude-desktop"
	Cursor        = "cursor"
)

// Scope tells where a config lives. Project configs sit in the current
// directory, which may be an untrusted clone, so callers treat them with care.
const (
	ScopeUser    = "user"
	ScopeProject = "project"
)

// maxConfigSize caps how much of one config file is read.
const maxConfigSize = 16 << 20

// Server is one MCP server entry from a client config.
type Server struct {
	Client     string
	ConfigPath string
	Scope      string
	Name       string
	Command    string
	Args       []string
	Env        map[string]string
	Remote     bool
	URL        string
	// Wrapped is true when the entry ran "afw proxy ... -- CMD" and
	// Command/Args now hold the inner command.
	Wrapped bool
}

// Find reads every known config under home and cwd. Missing files are
// skipped. A file that cannot be read or parsed does not stop the others:
// its servers are left out and the returned error (errors.Join of one error
// per bad file or entry, each naming the file) says so. The servers found
// are returned together with that error, sorted by client, config path, name.
func Find(home, cwd string) ([]Server, error) {
	readers := []func(home, cwd string) ([]Server, error){
		readClaudeCode, readClaudeDesktop, readCursor,
	}
	var all []Server
	var errs []error
	for _, r := range readers {
		s, err := r(home, cwd)
		all = append(all, s...)
		if err != nil {
			errs = append(errs, err)
		}
	}
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if a.Client != b.Client {
			return a.Client < b.Client
		}
		if a.ConfigPath != b.ConfigPath {
			return a.ConfigPath < b.ConfigPath
		}
		return a.Name < b.Name
	})
	return all, errors.Join(errs...)
}

// readCapped reads a file of at most maxConfigSize bytes. ok is false when
// the file does not exist.
func readCapped(path string) (data []byte, ok bool, err error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("clientcfg: %s: %w", path, err)
	}
	defer f.Close()
	data, err = io.ReadAll(io.LimitReader(f, maxConfigSize+1))
	if err != nil {
		return nil, false, fmt.Errorf("clientcfg: %s: %w", path, err)
	}
	if len(data) > maxConfigSize {
		return nil, false, fmt.Errorf("clientcfg: %s: larger than %d bytes", path, maxConfigSize)
	}
	return data, true, nil
}

// readMCPFile reads a file whose top level has an mcpServers object.
func readMCPFile(client, scope, path string) ([]Server, error) {
	data, ok, err := readCapped(path)
	if err != nil || !ok {
		return nil, err
	}
	var top struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
	}
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("clientcfg: %s: %w", path, err)
	}
	return parseServers(client, scope, path, top.MCPServers)
}

type entry struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
	URL     string            `json:"url"`
	Type    string            `json:"type"`
}

// parseServers turns an mcpServers object into Servers. A bad entry is
// reported and skipped; the rest are kept.
func parseServers(client, scope, path string, raw map[string]json.RawMessage) ([]Server, error) {
	var out []Server
	var errs []error
	for name, r := range raw {
		var e entry
		if err := json.Unmarshal(r, &e); err != nil {
			errs = append(errs, fmt.Errorf("clientcfg: %s: server %q: %w", path, name, err))
			continue
		}
		s := Server{
			Client: client, ConfigPath: path, Scope: scope, Name: name,
			Command: e.Command, Args: e.Args, Env: e.Env, URL: e.URL,
			Remote: e.URL != "" || e.Type == "http" || e.Type == "sse",
		}
		if !s.Remote {
			unwrap(&s)
		}
		out = append(out, s)
	}
	return out, errors.Join(errs...)
}

// unwrap replaces an "afw proxy ... -- CMD ARGS" entry by the inner command.
func unwrap(s *Server) {
	idx, ok := proxyCommandIndex(s.Command, s.Args)
	if !ok {
		return
	}
	s.Command, s.Args, s.Wrapped = s.Args[idx], s.Args[idx+1:], true
}

// proxyCommandIndex reports whether cmd and args run "afw proxy ... -- CMD"
// and returns the index of CMD in args.
func proxyCommandIndex(cmd string, args []string) (int, bool) {
	base := strings.TrimSuffix(filepath.Base(cmd), ".exe")
	if base != "afw" || len(args) == 0 || args[0] != "proxy" {
		return 0, false
	}
	for i := 1; i < len(args); i++ {
		if args[i] == "--" {
			if i+1 < len(args) && args[i+1] != "" {
				return i + 1, true
			}
			return 0, false
		}
		if !strings.HasPrefix(args[i], "-") || args[i] == "-" {
			return 0, false // flags end here, so this is what afw proxy starts
		}
		if proxyFlagTakesValue(args[i]) {
			i++
		}
	}
	return 0, false
}

func proxyFlagTakesValue(arg string) bool {
	switch arg {
	case "-name", "--name",
		"-mode", "--mode",
		"-on-unpinned", "--on-unpinned",
		"-max-line", "--max-line",
		"-policy", "--policy":
		return true
	}
	return false
}
