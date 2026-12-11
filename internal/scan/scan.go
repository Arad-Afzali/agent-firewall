// Package scan starts MCP servers from client configs and lists what they
// offer. Starting a server runs its code, so what may start is decided here
// and nowhere else.
package scan

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/Arad-Afzali/agent-firewall/internal/clientcfg"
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

// Options controls Run. The zero value starts user-scope servers only, with a
// 10 s timeout each and server stderr discarded.
type Options struct {
	// Timeout covers starting one server and listing everything. Default 10 s.
	Timeout time.Duration
	// NoExec starts nothing.
	NoExec bool
	// Project allows project-scope entries to start. They come from files in
	// the current directory, which may be an untrusted clone.
	Project bool
	// Stderr receives the servers' stderr; nil discards it.
	Stderr io.Writer
}

// Result is what one server gave.
type Result struct {
	Server clientcfg.Server
	Status Status
	// Message explains NotStarted and Error.
	Message   string
	Tools     []mcp.Tool
	Prompts   int
	Resources int
}

// Run scans servers one after another and returns one Result for each, in
// the same order.
func Run(ctx context.Context, servers []clientcfg.Server, opts Options) []Result {
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.Stderr == nil {
		opts.Stderr = io.Discard
	}
	out := make([]Result, 0, len(servers))
	for _, s := range servers {
		out = append(out, scanOne(ctx, s, opts))
	}
	return out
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

// Sanitize makes text from a config or a server safe to print: anything not
// printable becomes '?' (so no terminal escape survives), and the result is cut
// to max runes.
func Sanitize(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == max {
			b.WriteString("...")
			break
		}
		if !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// WriteTable prints one block per server: name, client, status and command
// name, then one line per tool name. It never prints args or env, which can
// hold tokens, and the config path is left out too.
func WriteTable(w io.Writer, rs []Result) {
	for _, r := range rs {
		s := r.Server
		cmd := ""
		if !s.Remote && s.Command != "" {
			cmd = "  cmd=" + Sanitize(filepath.Base(s.Command), 80)
		}
		fmt.Fprintf(w, "%s  [%s, %s]  %s%s\n", Sanitize(s.Name, 80), Sanitize(s.Client, 40),
			Sanitize(s.Scope, 20), statusText(r), cmd)
		for _, t := range r.Tools {
			fmt.Fprintf(w, "    %s\n", Sanitize(t.Name, 80))
		}
	}
}

func statusText(r Result) string {
	switch r.Status {
	case StatusOK:
		return fmt.Sprintf("ok (%d tools, %d prompts, %d resources)", len(r.Tools), r.Prompts, r.Resources)
	case StatusRemote:
		return "remote, not scanned"
	case StatusNotStarted:
		return "not started: " + Sanitize(r.Message, 120)
	default:
		return "error: " + Sanitize(r.Message, 200)
	}
}
