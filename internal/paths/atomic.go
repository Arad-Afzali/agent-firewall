package paths

import (
	"fmt"
	"os"
	"path/filepath"
)

// WriteFileAtomic replaces path with data so that readers see either the old
// file or the new one, never a partial write. It writes a temp file in the
// same directory (rename is only atomic within one filesystem), syncs it,
// renames it over path and syncs the directory. On any error the temp file is
// removed and the old file is left as it was.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	return writeFileAtomic(path, data, perm, writeAll)
}

func writeAll(f *os.File, data []byte) error {
	_, err := f.Write(data)
	return err
}

// writeFileAtomic takes the write step as a parameter so tests can make it
// fail halfway.
func writeFileAtomic(path string, data []byte, perm os.FileMode, write func(*os.File, []byte) error) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("paths: create temp file: %w", err)
	}
	tmp := f.Name()
	closed := false
	defer func() {
		if err != nil {
			if !closed {
				f.Close()
			}
			os.Remove(tmp)
		}
	}()

	if err = write(f, data); err != nil {
		return fmt.Errorf("paths: write %s: %w", tmp, err)
	}
	// CreateTemp makes the file 0600; set the requested mode explicitly so the
	// umask does not matter.
	if err = f.Chmod(perm); err != nil {
		return fmt.Errorf("paths: chmod %s: %w", tmp, err)
	}
	if err = f.Sync(); err != nil {
		return fmt.Errorf("paths: sync %s: %w", tmp, err)
	}
	closed = true
	if err = f.Close(); err != nil {
		return fmt.Errorf("paths: close %s: %w", tmp, err)
	}
	if err = os.Rename(tmp, path); err != nil {
		return fmt.Errorf("paths: rename to %s: %w", path, err)
	}
	// The rename is done; a failure below does not undo it, so the temp file
	// is already gone and the deferred cleanup removes nothing harmful.
	if err = syncDir(dir); err != nil {
		return fmt.Errorf("paths: sync dir %s: %w", dir, err)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
