package proxy

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"time"
)

// abandonGrace is how long Run waits for the client-side pump after closing
// Stdin. A Stdin that cannot be interrupted (a blocking tty) would otherwise
// hold Run; the process is about to exit anyway.
const abandonGrace = time.Second

// Run starts the server and relays between the client (Options.Stdin and
// Stdout) and the server until the server exits. It returns the server's exit
// code. When ctx ends the server is killed and ctx.Err() is returned with the
// code. No goroutine started by Run outlives it, except that a Stdin which
// cannot be interrupted may keep one blocked in read.
func Run(ctx context.Context, opts Options) (int, error) {
	o, err := opts.normalize()
	if err != nil {
		return 1, err
	}
	ch, err := startChild(o)
	if err != nil {
		return 1, fmt.Errorf("proxy: start %s: %w", filepath.Base(o.Command[0]), err)
	}
	p := newProxy(o, ch.stdin, o.Stdout)
	// Command name only: arguments may hold tokens.
	p.log("proxy.start", "command "+filepath.Base(o.Command[0]))

	waitErr := p.supervise(ctx, o, ch)
	code, err := exitCode(waitErr)
	p.log("proxy.exit", fmt.Sprintf("exit code %d", code))
	if err == nil {
		err = ctx.Err()
	}
	return code, err
}

// supervise runs the pumps and the process until the process is reaped and
// every goroutine is done, and returns the process's Wait result.
func (p *proxy) supervise(ctx context.Context, o Options, ch *child) error {
	c2s := goDone(func() { p.logPumpEnd(p.pumpClient(ctx, o.Stdin)) })
	s2c := goDone(func() { p.logPumpEnd(p.pumpServer(ctx, ch.stdout)) })
	waited := make(chan error, 1)
	go func() { waited <- ch.cmd.Wait() }()
	stopSignals := forwardSignals(o.Signals, ch.cmd.Process)
	defer stopSignals()

	var grace <-chan time.Time
	ctxDone := ctx.Done()
	var waitErr error
	for exited := false; !exited; {
		select {
		case <-c2s:
			p.withdrawAll(true)
			c2s, grace = nil, p.shutdown(ch, grace, o.StdinGrace)
		case <-s2c:
			s2c, grace = nil, p.shutdown(ch, grace, o.StdinGrace)
		case <-grace:
			ch.kill()
			grace = nil
		case <-ctxDone:
			ch.kill()
			ctxDone = nil
		case waitErr = <-waited:
			exited = true
		}
	}
	p.cleanup(o, ch, c2s, s2c)
	return waitErr
}

// shutdown closes the server's stdin and arms the kill timer, once.
func (p *proxy) shutdown(ch *child, armed <-chan time.Time, d time.Duration) <-chan time.Time {
	ch.closeStdin()
	if armed != nil {
		return armed
	}
	return time.After(d)
}

// cleanup runs after the process has been reaped: let the server's last
// lines through, then stop both pumps and close our ends.
func (p *proxy) cleanup(o Options, ch *child, c2s, s2c <-chan struct{}) {
	if s2c != nil && !waitFor(s2c, o.DrainGrace) {
		_ = ch.stdout.Close() // a grandchild still holds the pipe
		<-s2c
	}
	if c2s != nil {
		if c, ok := o.Stdin.(io.Closer); ok {
			_ = c.Close()
		}
		waitFor(c2s, abandonGrace)
	}
	ch.closeStdin()
	_ = ch.stdout.Close()
	p.closeQuit()
	p.withdrawAll(true)
	p.wg.Wait()
}

func (p *proxy) logPumpEnd(err error) {
	if err != nil {
		fmt.Fprintf(p.stderr, "afw: %v\n", err)
	}
}

// goDone runs f in a goroutine and returns a channel closed when it ends.
func goDone(f func()) chan struct{} {
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	return done
}

// waitFor reports whether done closed within d.
func waitFor(done <-chan struct{}, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}
