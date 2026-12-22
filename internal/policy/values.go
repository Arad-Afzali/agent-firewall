package policy

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
)

func (l *loader) setEnum(n *yaml.Node, key string, allowed []string, set func(string)) error {
	if isNull(n) {
		return nil
	}
	v, err := l.parseEnum(n, key, allowed)
	if err != nil {
		return err
	}
	set(v)
	return nil
}

func (l *loader) parseEnum(n *yaml.Node, key string, allowed []string) (string, error) {
	if n.Kind != yaml.ScalarNode {
		return "", l.err(n, "%s: must be one of %s", key, strings.Join(allowed, ", "))
	}
	if n.ShortTag() != "!!str" || !containsString(allowed, n.Value) {
		return "", l.err(n, "%s: %q is not one of %s", key, n.Value, strings.Join(allowed, ", "))
	}
	return n.Value, nil
}

func (l *loader) setBool(n *yaml.Node, key string, dst *bool) error {
	if isNull(n) {
		return nil
	}
	var v bool
	if n.Kind != yaml.ScalarNode || n.ShortTag() != "!!bool" || n.Decode(&v) != nil {
		return l.err(n, "%s: must be a boolean", key)
	}
	*dst = v
	return nil
}

func (l *loader) setThreshold(n *yaml.Node, key string, dst *float64) error {
	if isNull(n) {
		return nil
	}
	if n.Kind != yaml.ScalarNode || (n.ShortTag() != "!!float" && n.ShortTag() != "!!int") {
		return l.err(n, "%s: must be a number > 0 and <= 1", key)
	}
	var v float64
	if err := n.Decode(&v); err != nil {
		return l.err(n, "%s: invalid number %q", key, n.Value)
	}
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 || v > 1 {
		return l.err(n, "%s: must be > 0 and <= 1, got %v", key, v)
	}
	*dst = v
	return nil
}

// expandRootPath expands ~ and ~/... to the user's home directory, rejects
// ~user and relative paths, and cleans the resulting absolute path.
func expandRootPath(raw string) (string, error) {
	if raw == "" {
		return "", errors.New(`empty entry (if you meant the home directory, write "~" in quotes)`)
	}
	if strings.ContainsFunc(raw, unicode.IsControl) {
		return "", fmt.Errorf("%q must not contain control characters", raw)
	}
	var expanded string
	switch {
	case raw == "~" || strings.HasPrefix(raw, "~/"):
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("expand home directory: %w", err)
		}
		if !filepath.IsAbs(home) {
			return "", fmt.Errorf("home directory %q is not an absolute path", home)
		}
		if raw == "~" {
			expanded = home
		} else {
			expanded = filepath.Join(home, raw[2:])
		}
	case strings.HasPrefix(raw, "~"):
		return "", fmt.Errorf("%q uses ~user expansion, which is not supported", raw)
	case !filepath.IsAbs(raw):
		return "", fmt.Errorf("%q must be an absolute path", raw)
	default:
		expanded = raw
	}
	cleaned := filepath.Clean(expanded)
	if !filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("%q must resolve to an absolute path", raw)
	}
	return cleaned, nil
}

// validateHost checks that raw is a bare ASCII hostname or IP address with no
// scheme, path, port, wildcard, spaces, or IPv6 zone, returning it lower-cased.
func validateHost(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("entry must not be empty")
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= ' ' || c >= 0x7f {
			return "", fmt.Errorf("%q must be an ASCII host name or IP address without spaces", raw)
		}
	}
	if strings.ContainsAny(raw, "/\\?*@[]%#") {
		return "", fmt.Errorf("%q must be a bare host name or IP address (no scheme, path, port or wildcard)", raw)
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		if addr.Zone() != "" {
			return "", fmt.Errorf("%q must not contain an IPv6 zone", raw)
		}
		return strings.ToLower(raw), nil
	}
	if strings.Contains(raw, ":") {
		return "", fmt.Errorf("%q must not include a port or invalid IPv6 address", raw)
	}
	lower := strings.ToLower(raw)
	if err := validateHostname(lower); err != nil {
		return "", fmt.Errorf("%q: %w", raw, err)
	}
	return lower, nil
}

func validateHostname(host string) error {
	if len(host) > 253 {
		return errors.New("host name exceeds 253 characters")
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return errors.New("host name must not start or end with '.'")
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 {
			return errors.New("host name has an empty label")
		}
		if len(label) > 63 {
			return errors.New("host name label exceeds 63 characters")
		}
		if !isASCIIAlphaNum(label[0]) || !isASCIIAlphaNum(label[len(label)-1]) {
			return errors.New("host name label must start and end with a letter or digit")
		}
		for i := 1; i < len(label)-1; i++ {
			c := label[i]
			if !isASCIIAlphaNum(c) && c != '-' {
				return fmt.Errorf("invalid character %q in host name", c)
			}
		}
	}
	// Reject an all-numeric final label so invalid IPv4 literals such as
	// 999.999.999.999 are not accepted as DNS names (RFC 3696 §2).
	if isAllDigits(labels[len(labels)-1]) {
		return errors.New("not a valid IP address or host name")
	}
	return nil
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
