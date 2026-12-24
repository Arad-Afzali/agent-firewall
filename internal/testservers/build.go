// Package testservers builds the MCP servers under internal/testservers so
// tests can run them as child processes.
package testservers

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

var (
	mu    sync.Mutex
	dir   string
	built = map[string]string{}
)

// Build compiles ./internal/testservers/<name> once per process and returns
// the path of the binary. The output directory lives as long as the test
// binary's run and is not removed.
func Build(t testing.TB, name string) string {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	if p, ok := built[name]; ok {
		return p
	}
	if dir == "" {
		var err error
		if dir, err = os.MkdirTemp("", "afw-testservers-"); err != nil {
			t.Fatalf("testservers: %v", err)
		}
	}
	out, err := buildPkg(dir, "./internal/testservers/"+name)
	if err != nil {
		t.Fatalf("testservers: %v", err)
	}
	built[name] = out
	return out
}

// BuildTo compiles pkg (relative to the module root, such as "./cmd/afw" or
// "./internal/testservers/script") into dir and returns the binary path.
func BuildTo(dir, pkg string) (string, error) {
	mu.Lock()
	defer mu.Unlock()
	return buildPkg(dir, pkg)
}

func buildPkg(dir, pkg string) (string, error) {
	root, err := ModuleRoot()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create build dir %s: %w", dir, err)
	}
	name := filepath.Base(pkg)
	if name == "" || name == "." || name == "/" {
		return "", fmt.Errorf("invalid package %q", pkg)
	}
	out := filepath.Join(dir, name)
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", out, pkg)
	cmd.Dir = root
	if b, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build %s: %w\n%s", pkg, err, b)
	}
	return out, nil
}

// ModuleRoot walks up from the working directory to the folder with go.mod.
func ModuleRoot() (string, error) {
	d, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d, nil
		}
		parent := filepath.Dir(d)
		if parent == d {
			return "", fmt.Errorf("go.mod not found above the working directory")
		}
		d = parent
	}
}
