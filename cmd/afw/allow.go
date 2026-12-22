package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
)

const allowUsage = `usage: afw allow ID

Approves one blocked tool call matching ID for a single use within 10 minutes.
Must be run interactively in a terminal; non-interactive stdin is refused so an
agent with shell access cannot approve its own calls.
`

func runAllow(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return allowMain(args, stdin, isTerminalFile(stdin), stdout, stderr, nil, nil)
}

func allowMain(args []string, stdin io.Reader, isTerminal bool, stdout, stderr io.Writer, approvals *flow.Approvals, log *audit.Logger) int {
	fs := flag.NewFlagSet("afw allow", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stderr, allowUsage)
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "afw allow: expected one approval ID\n%s", allowUsage)
		return 2
	}
	if !isTerminal {
		fmt.Fprintln(stderr, "afw allow: stdin must be an interactive terminal (cannot approve non-interactively)")
		return 1
	}

	if approvals == nil {
		dir, err := flow.ApprovalsDir()
		if err != nil {
			fmt.Fprintf(stderr, "afw allow: %v\n", err)
			return 1
		}
		approvals, err = flow.NewApprovals(dir)
		if err != nil {
			fmt.Fprintf(stderr, "afw allow: %v\n", err)
			return 1
		}
	}

	id := fs.Arg(0)
	req, err := approvals.Get(id)
	if err != nil {
		fmt.Fprintf(stderr, "afw allow: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "Server: %s\n", pin.Sanitize(req.Server, 80))
	fmt.Fprintf(stdout, "Tool:   %s\n", pin.Sanitize(req.Tool, 80))
	fmt.Fprintf(stdout, "Reason: %s\n", pin.Sanitize(req.Reason, 500))
	fmt.Fprintln(stdout, "afw does not store the arguments: check them in your client first.")
	fmt.Fprintln(stdout, "This approval allows one matching call within 10 minutes.")
	fmt.Fprint(stdout, "Allow this call once? [y/N] ")

	line, err := readAnswerLine(stdin)
	if err != nil {
		fmt.Fprintf(stderr, "afw allow: read answer: %v\n", err)
		return 1
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	if ans != "y" && ans != "yes" {
		fmt.Fprintln(stdout, "Not approved.")
		return 1
	}

	if err := approvals.Approve(req); err != nil {
		fmt.Fprintf(stderr, "afw allow: %v\n", err)
		return 1
	}
	logApproval(req, log, stderr)
	fmt.Fprintln(stdout, "Approved for one call within 10 minutes.")
	return 0
}

func readAnswerLine(r io.Reader) (string, error) {
	if r == nil {
		return "", nil
	}
	br := bufio.NewReader(io.LimitReader(r, 1024))
	line, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return line, nil
}

func logApproval(req flow.Request, log *audit.Logger, stderr io.Writer) {
	opened := false
	if log == nil {
		var err error
		log, err = audit.OpenDefault()
		if err != nil {
			fmt.Fprintf(stderr, "afw allow: warning: audit log disabled: %v\n", err)
			return
		}
		opened = true
	}
	if opened {
		defer log.Close()
	}
	if err := log.Log(audit.Event{
		Server: req.Server,
		Event:  "call.approved",
		Tool:   req.Tool,
		Rule:   strings.Join(req.Rules, ","),
	}); err != nil {
		fmt.Fprintf(stderr, "afw allow: warning: audit log failed: %v\n", err)
	}
}

// isTerminalFile reports whether r is a character device other than /dev/null.
// SameFile detects /dev/null even when stdin was redirected via "< /dev/null".
func isTerminalFile(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	devNull, err := os.Stat(os.DevNull)
	if err != nil || os.SameFile(fi, devNull) {
		return false
	}
	return true
}
