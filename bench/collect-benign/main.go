// Command collect-benign runs `afw scan --format json` against each MCP server
// listed in bench/benign-servers.txt and writes their tool definitions to
// bench/data/benign.json (git-ignored).
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Arad-Afzali/agent-firewall/bench/internal/dataset"
	"github.com/Arad-Afzali/agent-firewall/internal/scan"
)

type serverSpec struct {
	Name        string
	Env         []string
	CmdTemplate []string
	RawCommand  string
}

func main() {
	serversPath := flag.String("servers", "bench/benign-servers.txt", "path to server list")
	outPath := flag.String("out", "bench/data/benign.json", "output path for benign corpus JSON")
	afwPath := flag.String("afw", "", "path to prebuilt afw binary (empty builds ./cmd/afw)")
	retry := flag.Bool("retry", true, "retry a server once on failure (helps cold npx/uvx downloads)")
	timeout := flag.Duration("timeout", 90*time.Second, "per-server command timeout")
	flag.Parse()

	if err := run(*serversPath, *outPath, *afwPath, *retry, *timeout); err != nil {
		fmt.Fprintf(os.Stderr, "collect-benign: %v\n", err)
		os.Exit(1)
	}
}

func run(serversPath, outPath, afwPath string, retry bool, timeout time.Duration) error {
	specs, err := parseServerList(serversPath)
	if err != nil {
		return err
	}
	if len(specs) == 0 {
		return fmt.Errorf("no servers listed in %s", serversPath)
	}

	tmpDir, err := os.MkdirTemp("", "afw-collect-benign-*")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	gitRepo := filepath.Join(tmpDir, "repo")
	if err := os.MkdirAll(gitRepo, 0o755); err != nil {
		return fmt.Errorf("create temp git dir: %w", err)
	}
	initCmd := exec.Command("git", "init", "-q", gitRepo)
	if out, err := initCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("init temp git repo: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	bin := afwPath
	if bin == "" {
		bin = filepath.Join(tmpDir, "afw")
		build := exec.Command("go", "build", "-o", bin, "./cmd/afw")
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			return fmt.Errorf("build afw: %w\n%s", err, strings.TrimSpace(string(out)))
		}
	}

	var collected []dataset.BenignServer
	var failed []string
	totalTools := 0

	for _, spec := range specs {
		attempts := 1
		if retry {
			attempts = 2
		}
		var srv dataset.BenignServer
		var scanErr error
		for attempt := 1; attempt <= attempts; attempt++ {
			srv, scanErr = scanServer(bin, spec, tmpDir, gitRepo, timeout)
			if scanErr == nil {
				break
			}
			if attempt < attempts {
				fmt.Fprintf(os.Stderr, "  %s: attempt %d failed (%v), retrying...\n", spec.Name, attempt, scanErr)
			}
		}
		if scanErr != nil {
			fmt.Fprintf(os.Stderr, "  FAIL  %-20s %v\n", spec.Name, scanErr)
			failed = append(failed, spec.Name)
			continue
		}
		fmt.Fprintf(os.Stderr, "  OK    %-20s %d tools\n", spec.Name, len(srv.Tools))
		totalTools += len(srv.Tools)
		collected = append(collected, srv)
	}

	if len(collected) == 0 {
		return fmt.Errorf("all %d servers failed", len(specs))
	}

	sort.Slice(collected, func(i, j int) bool {
		return collected[i].Name < collected[j].Name
	})

	corpus := dataset.BenignCorpus{
		Version:     1,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
		Servers:     collected,
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(corpus); err != nil {
		return fmt.Errorf("encode benign corpus: %w", err)
	}
	if err := os.WriteFile(outPath, buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", outPath, err)
	}

	fmt.Fprintf(os.Stderr, "Collected %d tools from %d/%d servers -> %s", totalTools, len(collected), len(specs), outPath)
	if len(failed) > 0 {
		fmt.Fprintf(os.Stderr, " (failed: %s)", strings.Join(failed, ", "))
	}
	fmt.Fprintln(os.Stderr)
	return nil
}

func scanServer(afwBin string, spec serverSpec, tmpDir, gitRepo string, timeout time.Duration) (dataset.BenignServer, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmdArgs := make([]string, 0, len(spec.CmdTemplate)+5)
	cmdArgs = append(cmdArgs, "scan", "--format", "json", "--fail-on", "critical", "--")
	for _, tok := range spec.CmdTemplate {
		tok = strings.ReplaceAll(tok, "{TMPDIR}", tmpDir)
		tok = strings.ReplaceAll(tok, "{GITREPO}", gitRepo)
		cmdArgs = append(cmdArgs, tok)
	}

	cmd := exec.CommandContext(ctx, afwBin, cmdArgs...)
	cmd.Env = append(os.Environ(), spec.Env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		// Exit code 3 means afw scan succeeded and reported findings at or above
		// --fail-on; exit code 1 may still have a JSONReport with server status/message.
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || (exitErr.ExitCode() != 3 && exitErr.ExitCode() != 1) {
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = err.Error()
			}
			return dataset.BenignServer{}, fmt.Errorf("afw scan: %s", msg)
		}
	}

	var rep scan.JSONReport
	if decErr := json.Unmarshal(stdout.Bytes(), &rep); decErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return dataset.BenignServer{}, fmt.Errorf("afw scan: %s", msg)
		}
		return dataset.BenignServer{}, fmt.Errorf("decode afw scan json: %w", decErr)
	}
	if len(rep.Servers) != 1 {
		return dataset.BenignServer{}, fmt.Errorf("expected 1 server in scan report, got %d", len(rep.Servers))
	}
	srv := rep.Servers[0]
	if srv.Status != scan.StatusOK {
		return dataset.BenignServer{}, fmt.Errorf("server status %s: %s", srv.Status, srv.Message)
	}
	if len(srv.Tools) == 0 {
		return dataset.BenignServer{}, fmt.Errorf("server returned 0 tools")
	}
	return dataset.BenignServer{
		Name:    spec.Name,
		Command: spec.RawCommand,
		Tools:   srv.Tools,
	}, nil
}

func parseServerList(path string) ([]serverSpec, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	var specs []serverSpec
	seen := make(map[string]struct{})
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "|", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("%s:%d: expected '<name> | <command>'", path, lineNo)
		}
		name := strings.TrimSpace(parts[0])
		rawCmd := strings.TrimSpace(parts[1])
		if name == "" || rawCmd == "" {
			return nil, fmt.Errorf("%s:%d: empty name or command", path, lineNo)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("%s:%d: duplicate server name %q", path, lineNo, name)
		}
		seen[name] = struct{}{}

		fields := strings.Fields(rawCmd)
		var env []string
		cmdIdx := 0
		for cmdIdx < len(fields) && isEnvAssignment(fields[cmdIdx]) {
			env = append(env, fields[cmdIdx])
			cmdIdx++
		}
		if cmdIdx >= len(fields) {
			return nil, fmt.Errorf("%s:%d: missing command after env assignments", path, lineNo)
		}
		specs = append(specs, serverSpec{
			Name:        name,
			Env:         env,
			CmdTemplate: fields[cmdIdx:],
			RawCommand:  strings.Join(fields[cmdIdx:], " "),
		})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return specs, nil
}

func isEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := tok[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}
