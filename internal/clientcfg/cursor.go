package clientcfg

import (
	"errors"
	"path/filepath"
	"runtime"
)

// goos is a variable only so the package reads it in one place.
var goos = runtime.GOOS

func readCursor(home, cwd string) ([]Server, error) {
	u, err1 := readMCPFile(Cursor, ScopeUser, filepath.Join(home, ".cursor", "mcp.json"))
	p, err2 := readMCPFile(Cursor, ScopeProject, filepath.Join(cwd, ".cursor", "mcp.json"))
	return append(u, p...), errors.Join(err1, err2)
}
