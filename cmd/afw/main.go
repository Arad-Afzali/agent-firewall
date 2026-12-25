// Command afw is a firewall for AI agents that use MCP tools.
package main

import (
	"fmt"
	"io"
	"os"
)

// version is set by the release build (.goreleaser.yaml).
var version = "0.0.0-dev"

const usage = `afw - a firewall for AI agents that use MCP tools

Usage:
  afw scan                     check the MCP servers in your client configs
  afw pin                      record a hash of every tool in afw.lock
  afw install                  wrap client MCP configs to run behind afw proxy
  afw uninstall                remove afw proxy from client MCP configs
  afw proxy -- <command...>    run an MCP server behind the firewall
  afw allow ID                 approve one blocked tool call for 10 minutes
  afw version                  print the version
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run returns the exit code so it can be tested without exiting.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}

	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, "afw", version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "proxy":
		return runProxy(args[1:], os.Stdin, stdout, stderr)
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "pin":
		return runPin(args[1:], stdout, stderr)
	case "install":
		return runInstall(args[1:], stdout, stderr)
	case "uninstall":
		return runUninstall(args[1:], stdout, stderr)
	case "allow":
		return runAllow(args[1:], os.Stdin, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "afw: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}
