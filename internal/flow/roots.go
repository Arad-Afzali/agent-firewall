package flow

import (
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// checkRootsOutside reports whether any path-like argument falls outside every
// configured root. It returns false when roots is empty.
func checkRootsOutside(roots []string, dir string, items []argString) bool {
	if len(roots) == 0 {
		return false
	}

	resolvedRoots := resolveRoots(roots)
	for _, item := range items {
		if !shouldCheckPath(item) {
			continue
		}
		if !pathAllowed(item.value, dir, resolvedRoots) {
			return true
		}
	}
	return false
}

func shouldCheckPath(item argString) bool {
	switch item.kind {
	case kindPath:
		return true
	case kindText:
		return false
	default:
		return looksLikePath(item.value)
	}
}

func looksLikePath(s string) bool {
	s = strings.TrimSpace(s)
	if s == "." || s == ".." {
		return true
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~") ||
		strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") {
		return true
	}
	if hasFileScheme(s) {
		return true
	}
	return strings.Contains(s, "/../")
}

func hasFileScheme(s string) bool {
	return len(s) >= 5 && strings.EqualFold(s[:5], "file:")
}

func resolveRoots(roots []string) []string {
	var out []string
	for _, r := range roots {
		if !filepath.IsAbs(r) || strings.ContainsRune(r, 0) || hasDotDot(r) {
			continue
		}
		resolved, err := resolveLongestExisting(r)
		if err != nil {
			continue
		}
		out = append(out, resolved)
	}
	return out
}

func pathAllowed(raw, dir string, roots []string) bool {
	if len(roots) == 0 {
		return false
	}
	p, ok := normalizeCandidatePath(raw, dir)
	if !ok {
		return false
	}
	resolved, err := resolveLongestExisting(p)
	if err != nil {
		return false
	}
	for _, root := range roots {
		if isWithinRoot(resolved, root) {
			return true
		}
	}
	return false
}

func normalizeCandidatePath(raw, dir string) (string, bool) {
	// Some servers trim spaces: " /etc/passwd" is relative here, absolute there.
	if strings.ContainsRune(raw, 0) || strings.TrimSpace(raw) != raw {
		return "", false
	}
	p := raw
	if hasFileScheme(raw) {
		var ok bool
		p, ok = parseFileURL(raw)
		if !ok {
			return "", false
		}
	}
	// Reject ".." before cleaning: servers may resolve ".." across symlinks
	// differently from filepath.Clean.
	if strings.ContainsRune(p, 0) || hasDotDot(p) {
		return "", false
	}
	if strings.HasPrefix(p, "~") {
		var ok bool
		p, ok = expandHomePath(p)
		if !ok {
			return "", false
		}
	}
	if !filepath.IsAbs(p) {
		if !filepath.IsAbs(dir) || strings.ContainsRune(dir, 0) || hasDotDot(dir) {
			return "", false
		}
		p = filepath.Join(dir, p)
	}
	return filepath.Clean(p), true
}

func parseFileURL(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" {
		return "", false
	}
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return "", false
	}
	if u.Path == "" || !filepath.IsAbs(u.Path) {
		return "", false
	}
	return u.Path, true
}

func expandHomePath(p string) (string, bool) {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return "", false
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) || strings.ContainsRune(home, 0) {
		return "", false
	}
	if p == "~" {
		return home, true
	}
	return filepath.Join(home, p[2:]), true
}

func hasDotDot(p string) bool {
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

// resolveLongestExisting resolves symlinks on the deepest existing prefix of p
// and appends the missing suffix. It uses Lstat so a dangling symlink counts
// as existing and fails EvalSymlinks instead of being skipped.
func resolveLongestExisting(p string) (string, error) {
	cur := filepath.Clean(p)
	var tail []string
	for {
		_, err := os.Lstat(cur)
		if err == nil {
			resolved, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", err
			}
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", err
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func isWithinRoot(path, root string) bool {
	if root == "/" {
		return strings.HasPrefix(path, "/")
	}
	return path == root || strings.HasPrefix(path, root+"/")
}
