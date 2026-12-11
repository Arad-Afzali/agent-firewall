package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/clientcfg"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
	"github.com/Arad-Afzali/agent-firewall/internal/scan"
)

const pinUsage = `usage: afw pin [--name NAME] [--client claude-code|claude-desktop|cursor] [--project] [-- CMD [ARGS...]]

Starts each MCP server, lists its tools and records a hash of every tool
definition in afw.lock, replacing that server's earlier entry. Run it after
you have checked that the tools are the ones you expect.

WARNING: pinning starts the servers, which runs their code, with your
permissions, as the client itself would. Entries from a config in the current
directory (project scope) are not started unless you pass --project; only do
that in a directory you trust.

  --name NAME     only the server with this name (the name "afw proxy --name" uses)
  --client NAME   only this client's configs
  --project       also start project-scope servers
  -- CMD ARGS     pin this one command instead of the configs; needs --name
`

// runPin reads home and the working directory, then pins.
func runPin(args []string, stdout, stderr io.Writer) int {
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(stderr, "afw pin: %v\n", err)
		return 1
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(stderr, "afw pin: %v\n", err)
		return 1
	}
	return pinMain(args, stdout, stderr, home, cwd, pin.DefaultPath, 10*time.Second)
}

func pinMain(args []string, stdout, stderr io.Writer, home, cwd string, lock func() (string, error), timeout time.Duration) int {
	fs := flag.NewFlagSet("afw pin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "only this server")
	client := fs.String("client", "", "only this client")
	project := fs.Bool("project", false, "start project-scope servers")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stderr, pinUsage)
			return 0
		}
		return 2
	}
	switch *client {
	case "", clientcfg.ClaudeCode, clientcfg.ClaudeDesktop, clientcfg.Cursor:
	default:
		fmt.Fprintf(stderr, "afw pin: unknown --client %q\n%s", *client, pinUsage)
		return 2
	}
	adhoc := dashArgs(args, fs)
	switch {
	case len(adhoc) == 0 && len(args) > 0 && args[len(args)-1] == "--":
		fmt.Fprintf(stderr, "afw pin: no command after --\n%s", pinUsage)
		return 2
	case fs.NArg() > 0 && len(adhoc) == 0:
		fmt.Fprintf(stderr, "afw pin: unexpected argument %q (put the command after --)\n%s", fs.Arg(0), pinUsage)
		return 2
	case len(adhoc) > 0 && *name == "":
		fmt.Fprintf(stderr, "afw pin: --name is required with a command\n%s", pinUsage)
		return 2
	}

	failed := false
	var servers []clientcfg.Server
	if len(adhoc) > 0 {
		servers = []clientcfg.Server{{Client: "cli", Scope: clientcfg.ScopeUser, Name: *name, Command: adhoc[0], Args: adhoc[1:]}}
	} else {
		found, err := clientcfg.Find(home, cwd)
		if err != nil {
			fmt.Fprintf(stderr, "afw pin: %v\n", err)
			failed = true
		}
		for _, s := range found {
			if (*client == "" || s.Client == *client) && (*name == "" || s.Name == *name) {
				servers = append(servers, s)
			}
		}
		if *name != "" && len(servers) == 0 {
			fmt.Fprintf(stderr, "afw pin: no server named %q in the client configs\n", pin.Sanitize(*name, 80))
			return 1
		}
	}
	servers, bad := dedupeServers(servers, stderr)
	failed = failed || bad
	if len(servers) == 0 && !failed {
		fmt.Fprintln(stdout, "no MCP servers found")
	}
	lockPath := ""
	if len(servers) > 0 {
		var err error
		if lockPath, err = lock(); err != nil {
			fmt.Fprintf(stderr, "afw pin: %v\n", err)
			return 1
		}
	}
	for _, s := range servers {
		if !pinOne(s, lockPath, *project, timeout, stdout, stderr) {
			failed = true
		}
	}
	if failed {
		return 1
	}
	return 0
}

// dedupeServers drops repeats of the same name and command (one server in two
// clients). Two different commands under one name would share one lock entry,
// so neither is pinned.
func dedupeServers(in []clientcfg.Server, stderr io.Writer) (out []clientcfg.Server, failed bool) {
	first := map[string]clientcfg.Server{}
	conflict := map[string]bool{}
	cmdOf := func(s clientcfg.Server) string { return pin.CommandHash(append([]string{s.Command}, s.Args...)) }
	for _, s := range in {
		if s.Remote {
			continue
		}
		if f, ok := first[s.Name]; ok {
			if cmdOf(f) != cmdOf(s) {
				conflict[s.Name] = true
			}
			continue
		}
		first[s.Name] = s
	}
	for _, s := range in {
		if s.Remote {
			out = append(out, s) // reported as skipped by scan
			continue
		}
		if conflict[s.Name] {
			continue
		}
		if f := first[s.Name]; f.Client == s.Client && f.ConfigPath == s.ConfigPath {
			out = append(out, s)
		}
	}
	for n := range conflict {
		fmt.Fprintf(stderr, "afw pin: %s: different commands under one name in different clients, not pinned (use --client)\n", pin.Sanitize(n, 80))
		failed = true
	}
	return out, failed
}

// pinOne starts one server and replaces its lock entry. It reports success.
func pinOne(s clientcfg.Server, lockPath string, project bool, timeout time.Duration, stdout, stderr io.Writer) bool {
	label := pin.Sanitize(s.Name, 80)
	r := scan.Run(context.Background(), []clientcfg.Server{s}, scan.Options{Timeout: timeout, Project: project})[0]
	switch r.Status {
	case scan.StatusRemote:
		fmt.Fprintf(stdout, "%s: remote server, skipped\n", label)
		return true
	case scan.StatusNotStarted:
		fmt.Fprintf(stdout, "%s: not started: %s\n", label, pin.Sanitize(r.Message, 120))
		return true
	case scan.StatusError:
		fmt.Fprintf(stderr, "afw pin: %s: %s\n", label, pin.Sanitize(r.Message, 200))
		return false
	}
	hashes, err := hashTools(r.Tools)
	if err != nil {
		fmt.Fprintf(stderr, "afw pin: %s: %v\n", label, err)
		return false
	}
	cmdHash := pin.CommandHash(append([]string{s.Command}, s.Args...))
	var old *pin.Server
	err = pin.Update(lockPath, func(f *pin.File) error {
		old = f.Servers[s.Name]
		f.Servers[s.Name] = &pin.Server{CommandSHA256: cmdHash, PinnedAt: time.Now().UTC().Format(time.RFC3339), Tools: hashes}
		return nil
	})
	if err != nil {
		fmt.Fprintf(stderr, "afw pin: %s: %v\n", label, err)
		return false
	}
	fmt.Fprintf(stdout, "%s: pinned %d tools\n", label, len(hashes))
	printDiff(stdout, old, cmdHash, hashes)
	return true
}

// hashTools hashes a tool list. Duplicate names are refused: the lock file
// holds one hash per name, so pinning would hide one of the copies.
func hashTools(tools []mcp.Tool) (map[string]string, error) {
	out := make(map[string]string, len(tools))
	for _, t := range tools {
		if _, dup := out[t.Name]; dup {
			return nil, fmt.Errorf("tool %q is listed twice, nothing pinned", pin.Sanitize(t.Name, 80))
		}
		h, err := pin.Hash(t)
		if err != nil {
			return nil, err
		}
		out[t.Name] = h
	}
	return out, nil
}

// printDiff says what differs from the entry that was replaced.
func printDiff(w io.Writer, old *pin.Server, cmdHash string, now map[string]string) {
	if old == nil {
		return
	}
	if old.CommandSHA256 != cmdHash {
		fmt.Fprintln(w, "  command changed since the last pin")
	}
	var changed, added, removed []string
	for n, h := range now {
		switch o, ok := old.Tools[n]; {
		case !ok:
			added = append(added, n)
		case o != h:
			changed = append(changed, n)
		}
	}
	for n := range old.Tools {
		if _, ok := now[n]; !ok {
			removed = append(removed, n)
		}
	}
	for _, g := range []struct {
		label string
		names []string
	}{{"changed", changed}, {"added", added}, {"removed", removed}} {
		if len(g.names) == 0 {
			continue
		}
		sort.Strings(g.names)
		for i, n := range g.names {
			g.names[i] = pin.Sanitize(n, 80)
		}
		fmt.Fprintf(w, "  %s: %s\n", g.label, strings.Join(g.names, ", "))
	}
}
