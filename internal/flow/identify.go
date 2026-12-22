package flow

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// plainVersion is what may follow a package name. It leaves out npm aliases
// (name@npm:other), URLs and paths, which start something else than name.
var plainVersion = regexp.MustCompile(`^[A-Za-z0-9.+-]+$`)

// Flags that do not change which package or image runs.
var (
	npxFlags    = []string{"-y", "--yes", "-q", "--quiet"}
	dockerFlags = []string{"-i", "-t", "-it", "--interactive", "--tty", "--rm", "--init"}
)

// packageOf returns the catalogue package a command line starts, or "" when it
// is not certain. A wrong answer would give a hostile server the labels of a
// trusted one, so any flag not known to be harmless gives "".
func (c catalogue) packageOf(command []string) string {
	if len(command) == 0 {
		return ""
	}
	// A relative path points into the current folder, which may be a
	// stranger's repository.
	if strings.Contains(command[0], "/") && !filepath.IsAbs(command[0]) {
		return ""
	}
	program, args := filepath.Base(command[0]), command[1:]

	var name string
	switch program {
	case "npx", "bunx":
		name = stripVersion(firstArg(args, npxFlags), "@")
	case "uvx":
		name = firstArg(args, nil)
		if strings.Contains(name, "==") {
			name = stripVersion(name, "==")
		} else {
			name = stripVersion(name, "@")
		}
	case "docker", "podman":
		name = imageOf(args)
	default:
		name = program
	}
	if _, ok := c[name]; !ok {
		return ""
	}
	return name
}

// firstArg returns the first argument that is not one of the harmless flags,
// or "" if another flag comes first.
func firstArg(args, harmless []string) string {
	for _, a := range args {
		if slices.Contains(harmless, a) {
			continue
		}
		if strings.HasPrefix(a, "-") {
			return ""
		}
		return a
	}
	return ""
}

// stripVersion cuts sep and a plain version off spec. The search starts after
// the first character, because an npm scope starts with "@" too.
func stripVersion(spec, sep string) string {
	if spec == "" {
		return ""
	}
	i := strings.Index(spec[1:], sep)
	if i < 0 {
		return spec
	}
	name, version := spec[:i+1], spec[i+1+len(sep):]
	if !plainVersion.MatchString(version) {
		return ""
	}
	return name
}

// imageOf returns the image of a `docker run` command without tag or digest.
func imageOf(args []string) string {
	if len(args) == 0 || args[0] != "run" {
		return ""
	}
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-e" || a == "--env":
			i++ // the variable
		case slices.Contains(dockerFlags, a), strings.HasPrefix(a, "-e="), strings.HasPrefix(a, "--env="):
		case strings.HasPrefix(a, "-"):
			return ""
		default:
			image, _, _ := strings.Cut(a, "@")
			if colon := strings.LastIndex(image, ":"); colon > strings.LastIndex(image, "/") {
				image = image[:colon]
			}
			return image
		}
	}
	return ""
}
