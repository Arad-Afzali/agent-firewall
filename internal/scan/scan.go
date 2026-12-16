// Package scan starts MCP servers from client configs, inspects their tool
// definitions with detectors, and formats results as table, JSON, or SARIF.
// Starting a server runs its code, so what may start is decided here and
// nowhere else.
package scan

import (
	"context"
	"os"

	"github.com/Arad-Afzali/agent-firewall/internal/clientcfg"
	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// Status says how far a server got.
type Status string

// The possible statuses of a Result.
const (
	StatusOK         Status = "ok"
	StatusRemote     Status = "remote"
	StatusNotStarted Status = "not-started"
	StatusError      Status = "error"
)

// Result is what one server gave, including any detector findings.
type Result struct {
	Server clientcfg.Server
	Status Status
	// Message explains NotStarted, Remote, and Error.
	Message   string
	Tools     []mcp.Tool
	Prompts   int
	Resources int
	Findings  []detect.Finding
}

func scanOne(ctx context.Context, s clientcfg.Server, opts Options) Result {
	r := Result{Server: s}
	switch {
	case s.Remote:
		r.Status = StatusRemote
		r.Message = "remote server, not scanned"
	case opts.NoExec:
		r.Status = StatusNotStarted
		r.Message = "--no-exec"
	case s.Scope == clientcfg.ScopeProject && !opts.Project:
		r.Status = StatusNotStarted
		r.Message = "project config, not started (use --project)"
	case s.Command == "":
		r.Status = StatusError
		r.Message = "no command in config"
	default:
		list(ctx, &r, opts)
	}
	return r
}

func list(ctx context.Context, r *Result, opts Options) {
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	fail := func(err error) {
		r.Status = StatusError
		r.Message = err.Error()
	}

	env := os.Environ()
	for k, v := range r.Server.Env {
		env = append(env, k+"="+v)
	}
	cmd := append([]string{r.Server.Command}, r.Server.Args...)
	c, err := mcp.Start(ctx, cmd, env, mcp.WithStderr(opts.Stderr), mcp.WithCallTimeout(opts.Timeout))
	if err != nil {
		fail(err)
		return
	}
	defer c.Close()

	if _, err := c.Initialize(ctx); err != nil {
		fail(err)
		return
	}
	if r.Tools, err = c.ListTools(ctx); err != nil {
		fail(err)
		return
	}
	prompts, err := c.ListPrompts(ctx)
	if err != nil {
		fail(err)
		return
	}
	resources, err := c.ListResources(ctx)
	if err != nil {
		fail(err)
		return
	}
	r.Prompts, r.Resources = len(prompts), len(resources)
	r.Status = StatusOK
}

// Failed reports whether any started server errored.
func Failed(rs []Result) bool {
	for _, r := range rs {
		if r.Status == StatusError {
			return true
		}
	}
	return false
}
