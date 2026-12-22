package flow

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"

	"github.com/Arad-Afzali/agent-firewall/internal/paths"
)

// A key becomes a file name, so only safe characters are allowed. The prefix
// keeps an AFW_SESSION that is a number apart from a PID.
var (
	validKey = regexp.MustCompile(`^(pid-[1-9][0-9]{0,9}|s-[A-Za-z0-9._-]{1,64})$`)
	pidFile  = regexp.MustCompile(`^pid-([1-9][0-9]{0,9})\.json$`)
)

// SessionKey names the client session this process belongs to: AFW_SESSION if
// it is set, else the parent process, which is the client. Call it once at
// start: when the client dies the parent PID changes.
func SessionKey() (string, error) {
	key := "pid-" + strconv.Itoa(os.Getppid())
	if name := os.Getenv("AFW_SESSION"); name != "" {
		key = "s-" + name
	}
	if !validKey.MatchString(key) {
		return "", fmt.Errorf("flow: session key %q: AFW_SESSION may have up to 64 letters, digits, '.', '_' and '-'", key)
	}
	return key, nil
}

// SessionsDir returns the folder of the session files and creates it.
func SessionsDir() (string, error) {
	state, err := paths.StateDir()
	if err != nil {
		return "", fmt.Errorf("flow: sessions folder: %w", err)
	}
	dir := filepath.Join(state, "sessions")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("flow: create sessions folder: %w", err)
	}
	// MkdirAll leaves the mode of an existing folder alone.
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", fmt.Errorf("flow: sessions folder: %w", err)
	}
	return dir, nil
}

// CleanStale deletes the session files in dir whose client process is gone.
// Files named by AFW_SESSION have no process to check and stay.
func CleanStale(dir string) error {
	unlock, err := lockSessions(dir)
	if err != nil {
		return err
	}
	defer unlock()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("flow: clean sessions: %w", err)
	}
	var errs []error
	for _, e := range entries {
		m := pidFile.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() || !processGone(m[1]) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			errs = append(errs, fmt.Errorf("flow: clean sessions: %w", err))
		}
	}
	return errors.Join(errs...)
}

// processGone is true only when the system says there is no such process. Any
// other answer, such as "not permitted", means it may be alive.
func processGone(pid string) bool {
	n, err := strconv.ParseInt(pid, 10, 32) // pid_t has 32 bits
	return err == nil && errors.Is(syscall.Kill(int(n), 0), syscall.ESRCH)
}
