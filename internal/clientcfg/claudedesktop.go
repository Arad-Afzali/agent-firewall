package clientcfg

import "path/filepath"

// desktopPath is where Claude Desktop keeps its config on goos. Windows is
// not supported yet; it gets the Linux path, which will simply not exist.
func desktopPath(home, goos string) string {
	if goos == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
	}
	return filepath.Join(home, ".config", "Claude", "claude_desktop_config.json")
}

func readClaudeDesktop(home, _ string) ([]Server, error) {
	return readMCPFile(ClaudeDesktop, ScopeUser, desktopPath(home, goos))
}
