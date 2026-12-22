package flow

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

// urlStart finds where a URL begins in a text. Browsers accept "https:host"
// and "https:\\host" for the web schemes, so any number of slashes counts.
var urlStart = regexp.MustCompile(`(?i)(?:https?|wss?|ftp):[/\\]*|[a-z][a-z0-9+.-]*://`)

// Punctuation that ends a sentence or a Markdown link, not a URL.
const trailingPunct = ".,;:!?)]}>\"'*_~`"

// maxURLWindow is how much of a text is read after each scheme. Without a limit
// a long text full of URLs and no spaces would take minutes.
const maxURLWindow = 2048

// hostList is the parsed egress_allow list. Names must match exactly.
type hostList struct {
	names map[string]bool
	addrs map[netip.Addr]bool
}

func newHostList(entries []string) hostList {
	list := hostList{names: make(map[string]bool), addrs: make(map[netip.Addr]bool)}
	for _, e := range entries {
		if addr, err := netip.ParseAddr(e); err == nil {
			list.addrs[addr] = true
		} else {
			list.names[strings.ToLower(e)] = true
		}
	}
	return list
}

// checkHostsDenied reports whether any URL in the arguments goes to a host that
// is not in allow. An empty list means no check. Long texts are only searched
// for egress tools: a link in a local file sends nothing.
func checkHostsDenied(allow []string, egress bool, items []argString) bool {
	if len(allow) == 0 {
		return false
	}
	list := newHostList(allow)
	for _, item := range items {
		ok := true
		switch {
		case item.kind == kindURL:
			ok = list.allowsField(item.value)
		case item.kind != kindText || egress:
			ok = list.allowsText(item.value)
		}
		if !ok {
			return true
		}
	}
	return false
}

// allowsField checks the value of a URL argument: a URL or a bare host. What
// cannot be understood is refused.
func (l hostList) allowsField(s string) bool {
	if s == "" || hasFileScheme(s) { // files are the root check's job
		return true
	}
	if strings.ContainsFunc(s, isBadURLRune) {
		return false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return l.addrs[addr]
	}
	var rest string
	if loc := urlStart.FindStringIndex(s); loc != nil && loc[0] == 0 {
		scheme, _, _ := strings.Cut(strings.ToLower(s), ":")
		// In "javascript://good.com/%0acode" the host is only a comment.
		if scheme == "javascript" || scheme == "vbscript" || scheme == "data" {
			return false
		}
		rest = s[loc[1]:]
	} else {
		rest = strings.TrimPrefix(s, "//")
		// "javascript:code+'@good.com'" would read as a user name and a host.
		if strings.Contains(authorityOf(rest), "@") {
			return false
		}
	}
	return l.allowsHost(rest) && l.allowsText(rest)
}

// allowsText checks every URL inside a text. The search goes on right after
// each scheme, because one URL can hold or touch the next one:
// "[a](https://good.com/x)![b](https://evil.com/?d=...)" has no space.
func (l hostList) allowsText(text string) bool {
	pos := 0
	for {
		loc := urlStart.FindStringIndex(text[pos:])
		if loc == nil {
			return true
		}
		start, after := pos+loc[0], pos+loc[1]
		pos = after
		window := untilSpace(text[after:min(len(text), after+maxURLWindow)])
		if len(authorityOf(window)) == maxURLWindow { // the host may go on
			return false
		}
		rest := strings.TrimRight(window, trailingPunct)
		if rest == "" || hasFileScheme(text[start:]) {
			continue
		}
		switch text[after-1] {
		case '\\':
			return false
		case ':': // no slashes: "https:host", but not "https: is a scheme"
			if !isAlnum(rest[0]) || start > 0 && isAlnum(text[start-1]) {
				continue
			}
		}
		if !l.allowsHost(rest) {
			return false
		}
	}
}

// allowsHost checks a URL without its scheme and slashes.
func (l hostList) allowsHost(rest string) bool {
	authority := authorityOf(rest)
	host := authority[strings.LastIndex(authority, "@")+1:]
	// Programs disagree on where a host with these characters ends, or
	// translate them into others.
	for _, r := range authority {
		if isBadURLRune(r) || r > unicode.MaxASCII {
			return false
		}
	}
	if strings.Contains(host, "%") {
		return false
	}
	u, err := url.Parse("http://" + authority)
	if err != nil {
		return false
	}
	name := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if addr, err := netip.ParseAddr(name); err == nil {
		return l.addrs[addr]
	}
	return l.names[name]
}

func authorityOf(rest string) string {
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		return rest[:i]
	}
	return rest
}

func untilSpace(s string) string {
	end := strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || r == '"' || r == '<' || r == '>'
	})
	if end < 0 {
		return s
	}
	return s[:end]
}

func isBadURLRune(r rune) bool {
	return r == '\\' || unicode.IsControl(r) || unicode.IsSpace(r)
}

func isAlnum(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}
