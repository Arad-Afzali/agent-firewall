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

const uninstallUsage = `usage: afw uninstall [--client claude-code|claude-desktop|cursor] [--project] [--all] [--dry-run]

Reverses afw install in place for entries recorded in install.json, keeping
settings changed since install and entries wrapped by hand.

  --client NAME   only this client's configs
  --project       with --all, also unwrap .mcp.json and .cursor/mcp.json in the current directory
  --all           also unwrap entries not put there by afw install
  --dry-run       show what would change without writing any files
`

// runUninstall reads home and cwd, then uninstalls.
func runUninstall(args []string, stdout, stderr io.Writer) int {
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintf(stderr, "afw uninstall: %v\n", err)
		return 1
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(stderr, "afw uninstall: %v\n", err)
		return 1
	}
	return uninstallMain(args, stdout, stderr, home, cwd)
}

func uninstallMain(args []string, stdout, stderr io.Writer, home, cwd string) int {
	fs := flag.NewFlagSet("afw uninstall", flag.ContinueOnError)
	fs.SetOutput(stderr)
	client := fs.String("client", "", "only this client")
	project := fs.Bool("project", false, "with --all, also unwrap project-scope configs")
	all := fs.Bool("all", false, "also unwrap entries not in install.json")
	dryRun := fs.Bool("dry-run", false, "show what would change without writing")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stderr, uninstallUsage)
			return 0
		}
		return 2
	}
	switch *client {
	case "", clientcfg.ClaudeCode, clientcfg.ClaudeDesktop, clientcfg.Cursor:
	default:
		fmt.Fprintf(stderr, "afw uninstall: unknown --client %q\n%s", *client, uninstallUsage)
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "afw uninstall: unexpected argument %q\n%s", fs.Arg(0), uninstallUsage)
		return 2
	}

	report, err := clientcfg.Uninstall(clientcfg.UninstallOptions{
		Home:    home,
		CWD:     cwd,
		Client:  *client,
		Project: *project,
		All:     *all,
		DryRun:  *dryRun,
	})
	if err != nil {
		fmt.Fprintf(stderr, "afw uninstall: %s\n", scan.Sanitize(err.Error(), 200))
		return 1
	}

	printed := 0
	for _, f := range report.Files {
		if f.Err != nil {
			fmt.Fprintf(stderr, "afw uninstall: %s: %s\n",
				scan.Sanitize(f.Path, 200), scan.Sanitize(f.Err.Error(), 200))
			continue
		}
		if f.Missing {
			printed++
			fmt.Fprintln(stdout, scan.Sanitize(f.Path, 200))
			if *dryRun {
				fmt.Fprintln(stdout, "  file no longer exists, would drop from record")
			} else {
				fmt.Fprintln(stdout, "  file no longer exists, dropped from record")
			}
			continue
		}
		if len(f.Entries) == 0 {
			continue
		}
		printed++
		fmt.Fprintln(stdout, scan.Sanitize(f.Path, 200))
		for _, e := range f.Entries {
			printUninstallEntry(stdout, f.Client, e, *dryRun)
		}
		if f.BackupPath != "" {
			fmt.Fprintf(stdout, "  backup: %s\n", scan.Sanitize(f.BackupPath, 200))
		}
	}

	if printed == 0 && !report.HasProblems() {
		fmt.Fprintln(stdout, "no installed MCP servers found")
	} else if !*dryRun && report.AnyChanged() {
		fmt.Fprintln(stdout, "\nRestart the client for changes to take effect.")
	} else if *dryRun && report.AnyChanged() {
		fmt.Fprintln(stdout, "\nDry run: no files were changed.")
	}

	if report.HasProblems() {
		return 1
	}
	return 0
}

func printUninstallEntry(w io.Writer, client string, e clientcfg.EntryResult, dryRun bool) {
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
		uninstallEntryState(e, dryRun),
		cmd,
	)
}

func uninstallEntryState(e clientcfg.EntryResult, dryRun bool) string {
	switch e.Status {
	case clientcfg.StatusUnwrapped:
		if dryRun {
			return "would unwrap"
		}
		return "unwrapped"
	case clientcfg.StatusStillWrapped:
		return "still behind afw, not put there by afw install"
	default:
		return scan.Sanitize(string(e.Status), 40)
	}
}
