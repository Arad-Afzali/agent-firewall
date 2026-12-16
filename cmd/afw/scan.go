package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/clientcfg"
	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/scan"
)

const scanUsage = `usage: afw scan [--client claude-code|claude-desktop|cursor] [--no-exec] [--project] [--verbose] [--format table|json|sarif] [--fail-on SEVERITY] [-- CMD [ARGS...]]

Lists the MCP servers in your client configs, inspects their tool definitions,
and reports security findings.

WARNING: scanning starts the servers, which runs their code, with your
permissions, as the client itself would. Entries from a config in the current
directory (project scope) are listed but not started unless you pass --project;
only do that in a directory you trust.

  --client NAME        only this client's configs
  --no-exec            read configs only, start nothing
  --project            also start project-scope servers
  --verbose            show the servers' stderr
  --format FORMAT      output format: table, json, sarif (default table)
  --fail-on SEVERITY   exit 3 on findings at or above severity: info, low, medium, high, critical (default high)
  -- CMD ARGS          scan this one server instead of the configs
`

// runScan reads home and the working directory, then scans.
func runScan(args []string, stdout, stderr io.Writer) int {
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(stderr, "afw scan: %v\n", err)
		return 1
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(stderr, "afw scan: %v\n", err)
		return 1
	}
	return scanMain(args, stdout, stderr, home, cwd, 10*time.Second)
}

func scanMain(args []string, stdout, stderr io.Writer, home, cwd string, timeout time.Duration) int {
	fs := flag.NewFlagSet("afw scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	client := fs.String("client", "", "only this client")
	noExec := fs.Bool("no-exec", false, "start nothing")
	project := fs.Bool("project", false, "start project-scope servers")
	verbose := fs.Bool("verbose", false, "show server stderr")
	formatFlag := fs.String("format", string(scan.FormatTable), "output format: table, json, sarif")
	failOnFlag := fs.String("fail-on", detect.High.String(), "exit 3 on findings at or above severity")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stderr, scanUsage)
			return 0
		}
		return 2
	}
	switch *client {
	case "", clientcfg.ClaudeCode, clientcfg.ClaudeDesktop, clientcfg.Cursor:
	default:
		fmt.Fprintf(stderr, "afw scan: unknown --client %q\n%s", *client, scanUsage)
		return 2
	}
	format, err := scan.ParseFormat(*formatFlag)
	if err != nil {
		fmt.Fprintf(stderr, "afw scan: %v\n%s", err, scanUsage)
		return 2
	}
	failOn, err := detect.ParseSeverity(*failOnFlag)
	if err != nil {
		fmt.Fprintf(stderr, "afw scan: invalid --fail-on: %v\n%s", err, scanUsage)
		return 2
	}
	adhoc := dashArgs(args, fs)
	if len(adhoc) == 0 && len(args) > 0 && args[len(args)-1] == "--" {
		// "afw scan --" with no command must not quietly scan every config.
		fmt.Fprintf(stderr, "afw scan: no command after --\n%s", scanUsage)
		return 2
	}
	if fs.NArg() > 0 && len(adhoc) == 0 {
		fmt.Fprintf(stderr, "afw scan: unexpected argument %q (put the command after --)\n%s", fs.Arg(0), scanUsage)
		return 2
	}

	var servers []clientcfg.Server
	failed := false
	if len(adhoc) > 0 {
		servers = []clientcfg.Server{{
			Client: "cli", Scope: clientcfg.ScopeUser, Name: "cli",
			Command: adhoc[0], Args: adhoc[1:],
		}}
	} else {
		found, err := clientcfg.Find(home, cwd)
		if err != nil {
			fmt.Fprintf(stderr, "afw scan: %v\n", err)
			failed = true
		}
		for _, s := range found {
			if *client == "" || s.Client == *client {
				servers = append(servers, s)
			}
		}
	}

	opts := scan.Options{Timeout: timeout, NoExec: *noExec, Project: *project, CrossCheck: detect.CheckCollisions}
	if *verbose {
		opts.Stderr = stderr
	}
	results := scan.Run(context.Background(), servers, opts)
	if err := scan.Write(stdout, format, results, scan.WriteOptions{Version: version}); err != nil {
		fmt.Fprintf(stderr, "afw scan: write %s: %v\n", format, err)
		return 1
	}
	if scan.HasSeverityAtLeast(results, failOn) {
		return 3
	}
	if failed || scan.Failed(results) {
		return 1
	}
	return 0
}

// dashArgs returns what followed a literal "--" in args, or nil. The flag
// package drops the "--", so a stray word before it cannot be told from a
// command without looking at the original arguments.
func dashArgs(args []string, fs *flag.FlagSet) []string {
	rest := fs.Args()
	if len(rest) == 0 {
		return nil
	}
	if len(args) >= len(rest) && len(args) > len(rest) && args[len(args)-len(rest)-1] == "--" {
		return rest
	}
	return nil
}
