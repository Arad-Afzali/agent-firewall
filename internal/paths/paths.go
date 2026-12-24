// Package paths resolves where afw keeps its files (ARCHITECTURE §3) and
// provides atomic writes and file locks for them.
package paths

import (
	"fmt"
	"os"
	"path/filepath"
)

const appDir = "afw"

// ConfigDir returns the config directory, creating it with mode 0700.
func ConfigDir() (string, error) {
	return resolve("config", "XDG_CONFIG_HOME", ".config")
}

// StateDir returns the state directory, creating it with mode 0700.
func StateDir() (string, error) {
	return resolve("state", "XDG_STATE_HOME", filepath.Join(".local", "state"))
}

// StateDirPath returns the state directory path without creating it. Dry-run
// commands use it to inspect state files without modifying the filesystem.
func StateDirPath() (string, error) {
	return resolvePath("state", "XDG_STATE_HOME", filepath.Join(".local", "state"))
}

// RuntimeDir returns the runtime directory, creating it with mode 0700. It
// falls back to StateDir when XDG_RUNTIME_DIR is unset or not absolute, so the
// sidecar socket always has a home.
func RuntimeDir() (string, error) {
	if home := os.Getenv("AFW_HOME"); home != "" {
		return ensureDir(filepath.Join(home, "run"))
	}
	if x := absEnv("XDG_RUNTIME_DIR"); x != "" {
		return ensureDir(filepath.Join(x, appDir))
	}
	return StateDir()
}

func resolve(sub, xdgVar, homeRel string) (string, error) {
	dir, err := resolvePath(sub, xdgVar, homeRel)
	if err != nil {
		return "", err
	}
	return ensureDir(dir)
}

func resolvePath(sub, xdgVar, homeRel string) (string, error) {
	if home := os.Getenv("AFW_HOME"); home != "" {
		return filepath.Join(home, sub), nil
	}
	if x := absEnv(xdgVar); x != "" {
		return filepath.Join(x, appDir), nil
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("paths: find home directory: %w", err)
	}
	return filepath.Join(h, homeRel, appDir), nil
}

// absEnv returns the variable's value, or "" when unset or relative: the XDG
// spec says relative values must be ignored.
func absEnv(name string) string {
	v := os.Getenv(name)
	if !filepath.IsAbs(v) {
		return ""
	}
	return v
}

// ensureDir creates dir (and parents) and forces the final element to 0700,
// because MkdirAll applies the umask and skips existing directories.
func ensureDir(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("paths: create %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", fmt.Errorf("paths: chmod %s: %w", dir, err)
	}
	return dir, nil
}
