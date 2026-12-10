//go:build unix

package paths

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
)

// Lock takes an exclusive flock on path+".lock" and returns a function that
// releases it. The sidecar file keeps locking apart from path itself, which
// WriteFileAtomic replaces by rename (a lock on the replaced inode would
// protect nothing). Each call opens its own descriptor, because flock belongs
// to the open file description: two Lock calls in one process exclude each
// other. The parent directory must exist. The unlock function is safe to call
// more than once.
func Lock(path string) (unlock func() error, err error) {
	lockPath := path + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("paths: open lock %s: %w", lockPath, err)
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("paths: lock %s: %w", lockPath, err)
	}
	var once sync.Once
	var unlockErr error
	return func() error {
		once.Do(func() {
			// Closing the descriptor drops the lock too; the explicit unlock
			// just makes the order obvious.
			uerr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			cerr := f.Close()
			unlockErr = errors.Join(uerr, cerr)
			if unlockErr != nil {
				unlockErr = fmt.Errorf("paths: unlock %s: %w", lockPath, unlockErr)
			}
		})
		return unlockErr
	}, nil
}
