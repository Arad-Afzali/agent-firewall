package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Arad-Afzali/agent-firewall/internal/clientcfg"
	"github.com/Arad-Afzali/agent-firewall/internal/scan"
)

const installUsage = `usage: afw install [--client claude-code|claude-desktop|cursor] [--project] [--dry-run]

Rewrites client MCP configs in place so stdio servers run behind afw proxy.
Writes a backup copy before changing any file and records wrapped entries in
install.json so afw uninstall can reverse the edit cleanly.

  --client NAME   only this client's configs
  --project       also edit .mcp.json and .cursor/mcp.json in the current directory
  --dry-run       show what would change without writing any files
`

// runInstall reads home, cwd and the afw executable path, then installs.
func runInstall(args []string, stdout, stderr io.Writer) int {
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(stderr, "afw install: %v\n", err)
		return 1
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(stderr, "afw install: %v\n", err)
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "afw install: %v\n", err)
		return 1
	}
	return installMain(args, stdout, stderr, home, cwd, exe)
}

func installMain(args []string, stdout, stderr io.Writer, home, cwd, exe string) int {
	fs := flag.NewFlagSet("afw install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	client := fs.String("client", "", "only this client")
	project := fs.Bool("project", false, "also edit project-scope configs")
	dryRun := fs.Bool("dry-run", false, "show what would change without writing")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stderr, installUsage)
			return 0
		}
		return 2
	}
	switch *client {
	case "", clientcfg.ClaudeCode, clientcfg.ClaudeDesktop, clientcfg.Cursor:
	default:
		fmt.Fprintf(stderr, "afw install: unknown --client %q\n%s", *client, installUsage)
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "afw install: unexpected argument %q\n%s", fs.Arg(0), installUsage)
		return 2
	}

	report, err := clientcfg.Install(clientcfg.InstallOptions{
		Home:    home,
		CWD:     cwd,
		Client:  *client,
		Project: *project,
		DryRun:  *dryRun,
		AfwPath: exe,
	})
	if err != nil {
		fmt.Fprintf(stderr, "afw install: %s\n", scan.Sanitize(err.Error(), 200))
		return 1
	}

	printed := 0
	for _, f := range report.Files {
		if f.Err != nil {
			fmt.Fprintf(stderr, "afw install: %s: %s\n",
				scan.Sanitize(f.Path, 200), scan.Sanitize(f.Err.Error(), 200))
			continue
		}
		if len(f.Entries) == 0 {
			continue
		}
		printed++
		fmt.Fprintln(stdout, scan.Sanitize(f.Path, 200))
		for _, e := range f.Entries {
			printInstallEntry(stdout, f.Client, e, *dryRun)
		}
		if f.BackupPath != "" {
			fmt.Fprintf(stdout, "  backup: %s\n", scan.Sanitize(f.BackupPath, 200))
		}
	}

	for _, c := range report.Conflicts {
		fmt.Fprintf(stderr,
			"afw install: warning: server %q has different commands across configs (afw.lock holds one entry per name)\n",
			scan.Sanitize(c.Name, 80))
	}

	if printed == 0 && !report.HasProblems() {
		fmt.Fprintln(stdout, "no MCP servers found")
	} else if !*dryRun && report.AnyChanged() {
		fmt.Fprintln(stdout, "\nRestart the client for changes to take effect.")
		fmt.Fprintln(stdout, `Run "afw pin" to record tool hashes now instead of at the first start.`)
	} else if *dryRun && report.AnyChanged() {
		fmt.Fprintln(stdout, "\nDry run: no files were changed.")
	}

	if report.HasProblems() {
		return 1
	}
	return 0
}

func printInstallEntry(w io.Writer, client string, e clientcfg.EntryResult, dryRun bool) {
	name := scan.Sanitize(e.Name, 80)
	if name == "" {
		name = "(empty)"
	}
	cmd := ""
	if e.Command != "" {
		cmd = "  cmd=" + scan.Sanitize(filepath.Base(e.Command), 80)
	}
	fmt.Fprintf(w, "  %s  [%s]  %s%s\n",
		name,
		scan.Sanitize(client, 40),
		installEntryState(e, dryRun),
		cmd,
	)
}

func installEntryState(e clientcfg.EntryResult, dryRun bool) string {
	switch e.Status {
	case clientcfg.StatusWrapped:
		if dryRun {
			return "would wrap"
		}
		return "wrapped"
	case clientcfg.StatusAlready:
		if e.Message != "" {
			return "already (" + scan.Sanitize(e.Message, 120) + ")"
		}
		return "already"
	case clientcfg.StatusRemote:
		return "remote, not protected"
	case clientcfg.StatusSkipped:
		return "skipped (" + scan.Sanitize(e.Message, 120) + ")"
	case clientcfg.StatusProblem:
		return "problem: " + scan.Sanitize(e.Message, 120)
	default:
		return scan.Sanitize(string(e.Status), 40)
	}
}
