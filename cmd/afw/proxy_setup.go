package main

import (
	"fmt"
	"io"
	"os"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/mlclient"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
	"github.com/Arad-Afzali/agent-firewall/internal/proxy"
)

type proxyRuntime struct {
	opts     proxy.Options
	log      *audit.Logger
	mlClient *mlclient.Client
}

func (r *proxyRuntime) close() {
	if r.mlClient != nil {
		_ = r.mlClient.Close()
	}
	if r.log != nil {
		_ = r.log.Close()
	}
}

func setupProxy(flags proxyFlags, stdin io.Reader, stdout, stderr io.Writer) (*proxyRuntime, error) {
	pol, err := loadProxyPolicy(flags, stderr)
	if err != nil {
		return nil, err
	}
	mode, onUnpinned := resolveProxySettings(flags, pol)

	log, err := audit.OpenDefault()
	if err != nil {
		fmt.Fprintf(stderr, "afw: warning: audit log disabled: %v\n", err)
		log = audit.Discard
	}
	rt := &proxyRuntime{log: log}
	ok := false
	defer func() {
		if !ok {
			rt.close()
		}
	}()

	deps, err := setupFlowDeps(mode, stderr)
	if err != nil {
		return nil, err
	}

	pinInsp, err := newPinInspector(flags.name, deps.session, flags.command, onUnpinned, mode, log, stderr)
	if err != nil {
		return nil, err
	}

	var mlInsp proxy.Inspector
	if pol.ML.Enabled {
		rt.mlClient, mlInsp = newMLInspector(flags.name, deps.session, pol.ML, log, stderr)
	}

	flowInsp, err := newFlowInspector(flags.name, flags.command, pol, deps, mode, log, stderr)
	if err != nil {
		return nil, err
	}

	rt.opts = proxy.Options{
		Name:      flags.name,
		Session:   deps.session,
		Command:   flags.command,
		Stdin:     stdin,
		Stdout:    stdout,
		Stderr:    stderr,
		Audit:     log,
		Mode:      mode,
		Inspector: chainInspectors(pinInsp, mlInsp, flowInsp),
		MaxLine:   flags.maxLine,
	}
	ok = true
	return rt, nil
}

func loadProxyPolicy(flags proxyFlags, stderr io.Writer) (*policy.Policy, error) {
	var (
		pol *policy.Policy
		err error
	)
	if flags.policySet {
		pol, err = policy.Load(flags.policyFile)
	} else {
		pol, err = policy.LoadDefault()
	}
	if err == nil {
		return pol, nil
	}
	// Only an explicit --mode monitor may fall back to defaults on a policy error.
	if flags.modeSet && flags.mode == proxy.Monitor {
		fmt.Fprintf(stderr, "afw: warning: policy load failed, using defaults: %v\n", err)
		return policy.Default(), nil
	}
	return nil, err
}

func resolveProxySettings(flags proxyFlags, pol *policy.Policy) (proxy.Mode, string) {
	mode := proxy.Enforce
	if pol.Mode == policy.ModeMonitor {
		mode = proxy.Monitor
	}
	if flags.modeSet {
		mode = flags.mode
	}
	onUnpinned := string(pol.Pins.OnUnpinned)
	if onUnpinned == "" {
		onUnpinned = "pin"
	}
	if flags.onUnpinnedSet {
		onUnpinned = flags.onUnpinned
	}
	return mode, onUnpinned
}

type flowDeps struct {
	session   string
	store     flow.Store
	approvals *flow.Approvals
	dir       string
}

// setupFlowDeps opens what the flow inspector needs. In enforce mode any
// failure stops the start; monitor mode warns and runs with what it has.
func setupFlowDeps(mode proxy.Mode, stderr io.Writer) (flowDeps, error) {
	var deps flowDeps
	var err error
	if deps.session, err = flow.SessionKey(); err == nil {
		deps.store, err = openSessionStore(deps.session, stderr)
	}
	if err != nil {
		if mode == proxy.Enforce {
			return deps, err
		}
		fmt.Fprintf(stderr, "afw: warning: session store disabled: %v\n", err)
	}
	if deps.approvals, err = openApprovals(); err != nil {
		if mode == proxy.Enforce {
			return deps, err
		}
		fmt.Fprintf(stderr, "afw: warning: approvals disabled: %v\n", err)
	}
	if deps.dir, err = os.Getwd(); err != nil {
		if mode == proxy.Enforce {
			return deps, err
		}
		fmt.Fprintf(stderr, "afw: warning: working directory unavailable: %v\n", err)
	}
	return deps, nil
}

// openSessionStore returns an untyped nil on error: a nil *FileStore inside the
// interface would not compare equal to nil.
func openSessionStore(session string, stderr io.Writer) (flow.Store, error) {
	dir, err := flow.SessionsDir()
	if err != nil {
		return nil, err
	}
	if err := flow.CleanStale(dir); err != nil {
		fmt.Fprintf(stderr, "afw: warning: clean stale sessions: %v\n", err)
	}
	st, err := flow.NewFileStore(dir, session)
	if err != nil {
		return nil, err
	}
	return st, nil
}

func openApprovals() (*flow.Approvals, error) {
	dir, err := flow.ApprovalsDir()
	if err != nil {
		return nil, err
	}
	return flow.NewApprovals(dir)
}

// newPinInspector builds the pin inspector over the lock file in the config
// directory. When that directory cannot be resolved, enforce mode refuses to
// start (it would run unchecked); monitor mode warns and runs without pins.
func newPinInspector(name, session string, cmd []string, onUnpinned string, mode proxy.Mode, log *audit.Logger, stderr io.Writer) (proxy.Inspector, error) {
	lock, err := pin.DefaultPath()
	if err != nil {
		if mode == proxy.Monitor {
			fmt.Fprintf(stderr, "afw: warning: pinning disabled: %v\n", err)
			return nil, nil
		}
		return nil, err
	}
	pi, err := proxy.NewPinInspector(proxy.PinConfig{
		Server: name, Session: session, Command: cmd, LockPath: lock, OnUnpinned: onUnpinned,
		Mode: mode, Audit: log, Stderr: stderr,
	})
	if err != nil {
		return nil, err
	}
	return pi, nil
}

// newMLInspector builds the optional AFW-D010 inspector over the default
// sidecar socket. AFW-D010 stays log-only until T23 calibrates ml.threshold.
func newMLInspector(name, session string, ml policy.ML, log *audit.Logger, stderr io.Writer) (*mlclient.Client, proxy.Inspector) {
	if ml.OnSidecarDown == policy.SidecarDownDeny {
		fmt.Fprintf(stderr, "afw: warning: ml.on_sidecar_down=deny has no effect yet; AFW-D010 is log-only until thresholds are set\n")
	}
	client, err := mlclient.NewDefault()
	if err != nil {
		_ = log.Log(audit.Event{Session: session, Server: name, Event: "sidecar.down", Rule: "AFW-D010", Detail: err.Error()})
		fmt.Fprintf(stderr, "afw: warning: scoring sidecar unavailable, continuing with static rules only: %v\n", err)
		return nil, nil
	}
	mi, err := proxy.NewMLInspector(proxy.MLConfig{
		Server: name, Session: session, Client: client, Threshold: ml.Threshold, Audit: log, Stderr: stderr,
	})
	if err != nil {
		_ = client.Close()
		fmt.Fprintf(stderr, "afw: warning: ML detector disabled: %v\n", err)
		return nil, nil
	}
	return client, mi
}

func newFlowInspector(name string, cmd []string, pol *policy.Policy, deps flowDeps, mode proxy.Mode, log *audit.Logger, stderr io.Writer) (proxy.Inspector, error) {
	// newPinInspector has already refused to start in enforce mode, or warned,
	// when there is no path.
	lock, _ := pin.DefaultPath()
	fi, err := proxy.NewFlowInspector(proxy.FlowConfig{
		Server:    name,
		Command:   cmd,
		Dir:       deps.dir,
		Policy:    pol,
		Store:     deps.store,
		Approvals: deps.approvals,
		Session:   deps.session,
		LockPath:  lock,
		Mode:      mode,
		Audit:     log,
		Stderr:    stderr,
	})
	if err != nil {
		if mode == proxy.Monitor {
			fmt.Fprintf(stderr, "afw: warning: flow inspector disabled: %v\n", err)
			return nil, nil
		}
		return nil, err
	}
	return fi, nil
}

// chainInspectors combines non-nil inspectors in order (pins, ML, flow).
func chainInspectors(insps ...proxy.Inspector) proxy.Inspector {
	var active []proxy.Inspector
	for _, i := range insps {
		if i != nil {
			active = append(active, i)
		}
	}
	switch len(active) {
	case 0:
		return nil
	case 1:
		return active[0]
	default:
		return proxy.Chain(active...)
	}
}
