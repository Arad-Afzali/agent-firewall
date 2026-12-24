package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/Arad-Afzali/agent-firewall/internal/proxy"
)

const proxyUsage = "usage: afw proxy --name NAME [--mode enforce|monitor] [--on-unpinned pin|hide] [--max-line BYTES] [--policy FILE] -- CMD [ARGS...]\n"

type proxyFlags struct {
	name          string
	mode          proxy.Mode
	modeSet       bool
	onUnpinned    string
	onUnpinnedSet bool
	maxLine       int
	policyFile    string
	policySet     bool
	command       []string
}

// runProxy parses the proxy command line and runs the proxy. It returns the
// server's exit code, or 2 for a usage error.
func runProxy(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags, code, ok := parseProxyFlags(args, stderr)
	if !ok {
		return code
	}

	rt, err := setupProxy(flags, stdin, stdout, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "afw proxy: %v\n", err)
		return 1
	}
	defer rt.close()

	sigs, stop := proxy.NotifySignals()
	defer stop()
	rt.opts.Signals = sigs

	code, err = proxy.Run(context.Background(), rt.opts)
	if err != nil {
		fmt.Fprintf(stderr, "afw proxy: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}

func parseProxyFlags(args []string, stderr io.Writer) (proxyFlags, int, bool) {
	fs := flag.NewFlagSet("afw proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "server name for the audit log (required)")
	mode := fs.String("mode", "enforce", "enforce or monitor (overrides policy when set)")
	onUnpinned := fs.String("on-unpinned", "pin", "pin or hide tools not in afw.lock (overrides policy when set)")
	maxLine := fs.Int("max-line", 0, "longest accepted line in bytes (default 32 MiB)")
	policyFile := fs.String("policy", "", "path to policy file (default afw.yaml in config dir)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stderr, proxyUsage)
			return proxyFlags{}, 0, false
		}
		return proxyFlags{}, 2, false
	}

	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	m, err := parseMode(*mode)
	switch {
	case err != nil:
		fmt.Fprintf(stderr, "afw proxy: %v\n%s", err, proxyUsage)
		return proxyFlags{}, 2, false
	case *name == "":
		fmt.Fprintf(stderr, "afw proxy: --name is required\n%s", proxyUsage)
		return proxyFlags{}, 2, false
	case *onUnpinned != "pin" && *onUnpinned != "hide":
		fmt.Fprintf(stderr, "afw proxy: --on-unpinned must be pin or hide, got %q\n%s", *onUnpinned, proxyUsage)
		return proxyFlags{}, 2, false
	case *maxLine < 0:
		fmt.Fprintf(stderr, "afw proxy: --max-line must not be negative\n%s", proxyUsage)
		return proxyFlags{}, 2, false
	case fs.NArg() == 0:
		fmt.Fprintf(stderr, "afw proxy: no command given\n%s", proxyUsage)
		return proxyFlags{}, 2, false
	}

	return proxyFlags{
		name:          *name,
		mode:          m,
		modeSet:       visited["mode"],
		onUnpinned:    *onUnpinned,
		onUnpinnedSet: visited["on-unpinned"],
		maxLine:       *maxLine,
		policyFile:    *policyFile,
		policySet:     visited["policy"],
		command:       fs.Args(),
	}, 0, true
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
