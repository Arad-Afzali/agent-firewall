package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/proxy"
)

const proxyUsage = "usage: afw proxy --name NAME [--mode enforce|monitor] [--max-line BYTES] -- CMD [ARGS...]\n"

// runProxy parses the proxy command line and runs the proxy. It returns the
// server's exit code, or 2 for a usage error.
func runProxy(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("afw proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "server name for the audit log (required)")
	mode := fs.String("mode", "enforce", "enforce or monitor")
	maxLine := fs.Int("max-line", 0, "longest accepted line in bytes (default 32 MiB)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stderr, proxyUsage)
			return 0
		}
		return 2
	}
	m, err := parseMode(*mode)
	switch {
	case err != nil:
		fmt.Fprintf(stderr, "afw proxy: %v\n%s", err, proxyUsage)
		return 2
	case *name == "":
		fmt.Fprintf(stderr, "afw proxy: --name is required\n%s", proxyUsage)
		return 2
	case *maxLine < 0:
		fmt.Fprintf(stderr, "afw proxy: --max-line must not be negative\n%s", proxyUsage)
		return 2
	case fs.NArg() == 0:
		fmt.Fprintf(stderr, "afw proxy: no command given\n%s", proxyUsage)
		return 2
	}

	log, err := audit.OpenDefault()
	if err != nil {
		fmt.Fprintf(stderr, "afw: warning: audit log disabled: %v\n", err)
		log = audit.Discard
	}
	defer log.Close()

	sigs, stop := proxy.NotifySignals()
	defer stop()
	code, err := proxy.Run(context.Background(), proxy.Options{
		Name: *name, Command: fs.Args(),
		Stdin: stdin, Stdout: stdout, Stderr: stderr,
		Audit: log, Mode: m, MaxLine: *maxLine, Signals: sigs,
	})
	if err != nil {
		fmt.Fprintf(stderr, "afw proxy: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}

func parseMode(s string) (proxy.Mode, error) {
	switch s {
	case "enforce":
		return proxy.Enforce, nil
	case "monitor":
		return proxy.Monitor, nil
	}
	return 0, fmt.Errorf("--mode must be enforce or monitor, got %q", s)
}
