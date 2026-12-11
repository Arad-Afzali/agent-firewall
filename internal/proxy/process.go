package proxy

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// child is the server process and our ends of its stdin and stdout.
type child struct {
	cmd    *exec.Cmd
	stdin  *os.File
	stdout *os.File

	closeIn sync.Once
}

// startChild runs the command with our own pipes. The pipes are plain files,
// so os/exec starts no copying goroutine for them, and Wait never closes our
// read end before the last line is read.
func startChild(o Options) (*child, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return nil, err
	}
	cmd := exec.Command(o.Command[0], o.Command[1:]...)
	cmd.Env = o.Env
	cmd.Stdin, cmd.Stdout = inR, outW
	if o.Stderr != io.Discard {
		cmd.Stderr = o.Stderr
	}
	cmd.WaitDelay = 2 * time.Second // bounds the stderr copy if a grandchild holds it
	err = cmd.Start()
	inR.Close() // the child has its own copies
	outW.Close()
	if err != nil {
		inW.Close()
		outR.Close()
		return nil, err
	}
	return &child{cmd: cmd, stdin: inW, stdout: outR}, nil
}

// closeStdin tells the server the client is gone. Safe to call twice.
func (c *child) closeStdin() { c.closeIn.Do(func() { _ = c.stdin.Close() }) }

// kill stops the server and closes our end of its stdout. Killing alone is
// not enough: a launcher such as npx runs the real server as a grandchild
// that keeps the pipe open, and the pump would never see end of file.
func (c *child) kill() {
	_ = c.cmd.Process.Kill()
	_ = c.stdout.Close()
}

// exitCode turns the result of Wait into the proxy's exit code. A process
// ended by a signal reports 128+signal, as a shell does.
func exitCode(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return 1, err
	}
	if c := ee.ExitCode(); c >= 0 {
		return c, nil
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), nil
	}
	return 1, nil
}

// NotifySignals returns a channel of SIGINT and SIGTERM for Options.Signals,
// and a function that stops delivery. Kept apart from Run so tests install no
// handlers.
func NotifySignals() (<-chan os.Signal, func()) {
	c := make(chan os.Signal, 4)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	return c, func() { signal.Stop(c) }
}

// forwardSignals passes signals on to the process until the returned stop
// function is called, which also waits for the goroutine.
func forwardSignals(sigs <-chan os.Signal, p *os.Process) (stop func()) {
	if sigs == nil {
		return func() {}
	}
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case s := <-sigs:
				_ = p.Signal(s) // fails only if the process is already gone
			case <-quit:
				return
			}
		}
	}()
	return func() { close(quit); <-done }
}
