package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/mlclient"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
	"github.com/Arad-Afzali/agent-firewall/internal/proxy"
)

const proxyUsage = "usage: afw proxy --name NAME [--mode enforce|monitor] [--on-unpinned pin|hide] [--max-line BYTES] -- CMD [ARGS...]\n"

// runProxy parses the proxy command line and runs the proxy. It returns the
// server's exit code, or 2 for a usage error.
func runProxy(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("afw proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "server name for the audit log (required)")
	mode := fs.String("mode", "enforce", "enforce or monitor")
	onUnpinned := fs.String("on-unpinned", "pin", "pin (trust on first use) or hide tools that are not in afw.lock")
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
	case *onUnpinned != "pin" && *onUnpinned != "hide":
		fmt.Fprintf(stderr, "afw proxy: --on-unpinned must be pin or hide, got %q\n%s", *onUnpinned, proxyUsage)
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

	insp, err := newPinInspector(*name, fs.Args(), *onUnpinned, m, log, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "afw proxy: %v\n", err)
		return 1
	}
	mlClient, mlInsp := newMLInspector(*name, m, log, stderr)
	if mlClient != nil {
		defer mlClient.Close()
	}
	switch {
	case insp != nil && mlInsp != nil:
		insp = proxy.Chain(insp, mlInsp)
	case mlInsp != nil:
		insp = mlInsp
	}

	sigs, stop := proxy.NotifySignals()
	defer stop()
	code, err := proxy.Run(context.Background(), proxy.Options{
		Name: *name, Command: fs.Args(),
		Stdin: stdin, Stdout: stdout, Stderr: stderr,
		Audit: log, Mode: m, Inspector: insp, MaxLine: *maxLine, Signals: sigs,
	})
	if err != nil {
		fmt.Fprintf(stderr, "afw proxy: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}

// newPinInspector builds the pin inspector over the lock file in the config
// directory. When that directory cannot be resolved, enforce mode refuses to
// start (it would run unchecked); monitor mode warns and runs without pins.
func newPinInspector(name string, cmd []string, onUnpinned string, mode proxy.Mode, log *audit.Logger, stderr io.Writer) (proxy.Inspector, error) {
	lock, err := pin.DefaultPath()
	if err != nil {
		if mode == proxy.Monitor {
			fmt.Fprintf(stderr, "afw: warning: pinning disabled: %v\n", err)
			return nil, nil
		}
		return nil, err
	}
	pi, err := proxy.NewPinInspector(proxy.PinConfig{
		Server: name, Command: cmd, LockPath: lock, OnUnpinned: onUnpinned,
		Mode: mode, Audit: log, Stderr: stderr,
	})
	if err != nil {
		return nil, err
	}
	return pi, nil
}

// newMLInspector builds the optional AFW-D010 inspector over the default
// sidecar socket. Under the default warn policy, socket resolution errors
// degrade to static rules only instead of blocking startup.
func newMLInspector(name string, mode proxy.Mode, log *audit.Logger, stderr io.Writer) (*mlclient.Client, proxy.Inspector) {
	client, err := mlclient.NewDefault()
	if err != nil {
		_ = log.Log(audit.Event{Server: name, Event: "sidecar.down", Rule: "AFW-D010", Detail: err.Error()})
		fmt.Fprintf(stderr, "afw: warning: scoring sidecar unavailable, continuing with static rules only: %v\n", err)
		return nil, nil
	}
	// AFW-D010 only logs for now, whatever the proxy mode: the default model
	// scores some benign tool descriptions above 0.9 (see T13), so it must
	// not hide tools until T23 picks the model and threshold on held-out data.
	_ = mode
	mi, err := proxy.NewMLInspector(proxy.MLConfig{
		Server: name, Client: client, Mode: proxy.Monitor, Audit: log, Stderr: stderr,
	})
	if err != nil {
		_ = client.Close()
		fmt.Fprintf(stderr, "afw: warning: ML detector disabled: %v\n", err)
		return nil, nil
	}
	return client, mi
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
