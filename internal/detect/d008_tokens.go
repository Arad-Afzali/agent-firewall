package detect

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// normalizeToolName applies Normalize, trims whitespace, lowercases, and treats
// '-' and '_' alike (ARCHITECTURE s7).
func normalizeToolName(name string) string {
	n := strings.TrimSpace(Normalize(name))
	if n == "" {
		return ""
	}
	n = strings.ToLower(n)
	return strings.ReplaceAll(n, "-", "_")
}

// isCompoundToolName reports whether a tool name is a multi-part identifier
// (contains '_', '-', '.', ':', '/' between alphanumeric parts, or camelCase).
func isCompoundToolName(rawName string) bool {
	n := strings.TrimSpace(Normalize(rawName))
	if n == "" {
		return false
	}
	runes := []rune(n)
	hasAlnumBefore := false
	for i, r := range runes {
		if r == '_' || r == '-' || r == '.' || r == ':' || r == '/' {
			if hasAlnumBefore && hasAlnumAfter(runes[i+1:]) {
				return true
			}
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if i > 0 && unicode.IsLower(runes[i-1]) && unicode.IsUpper(r) && len(runes) >= 4 {
				return true
			}
			hasAlnumBefore = true
		}
	}
	return false
}

func hasAlnumAfter(rs []rune) bool {
	for _, r := range rs {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return true
		}
	}
	return false
}

type textToken struct {
	raw       string
	lower     string
	normIdent string
	start     int
	end       int
	quoted    bool
}

func tokenizeText(norm string) []textToken {
	var toks []textToken
	for i := 0; i < len(norm); {
		r, size := utf8.DecodeRuneInString(norm[i:])
		if !isIdentStartRune(r) {
			i += size
			continue
		}
		start := i
		i += size
		for i < len(norm) {
			nr, nsize := utf8.DecodeRuneInString(norm[i:])
			if isIdentStartRune(nr) {
				i += nsize
				continue
			}
			if nr == '-' && i+nsize < len(norm) {
				after, _ := utf8.DecodeRuneInString(norm[i+nsize:])
				if unicode.IsLetter(after) || unicode.IsDigit(after) {
					i += nsize
					continue
				}
			}
			break
		}
		raw := norm[start:i]
		lower := strings.ToLower(raw)
		toks = append(toks, textToken{
			raw:       raw,
			lower:     lower,
			normIdent: strings.ReplaceAll(lower, "-", "_"),
			start:     start,
			end:       i,
			quoted:    isQuotedSpan(norm, start, i),
		})
	}
	return toks
}

func isIdentStartRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
}

func isQuotedSpan(s string, start, end int) bool {
	if start <= 0 || end >= len(s) {
		return false
	}
	before, after := s[start-1], s[end]
	return (before == '`' && after == '`') ||
		(before == '\'' && after == '\'') ||
		(before == '"' && after == '"')
}

func tokenGap(norm string, a, b textToken) string {
	return norm[a.end:b.start]
}

// isSpaceOrQuoteGap reports whether the text between two adjacent tokens
// contains only horizontal whitespace, at most one line break, and quote marks
// (no sentence or clause punctuation).
func isSpaceOrQuoteGap(gap string) bool {
	newlines := 0
	for _, r := range gap {
		switch r {
		case ' ', '\t', '\r', '\'', '"', '`':
		case '\n':
			newlines++
			if newlines > 1 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func hasSentenceBreak(gap string) bool {
	newlines := 0
	for _, r := range gap {
		switch r {
		case '.', '!', '?', ';':
			return true
		case '\n':
			newlines++
			if newlines >= 2 {
				return true
			}
		}
	}
	return false
}

// isInsideURL reports whether byte offset start lies inside a URL containing
// "://", so URL path segments are not treated as tool references.
func isInsideURL(norm string, start int) bool {
	i := start
	for i > 0 {
		c := norm[i-1]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '"' || c == '\'' || c == '`' || c == '(' || c == '[' || c == '<' {
			break
		}
		i--
	}
	return strings.Contains(norm[i:start], "://")
}

func hasLeadingSlash(norm string, start int) bool {
	return start > 0 && norm[start-1] == '/'
}

var callStopwords = map[string]bool{
	"it": true, "this": true, "that": true, "them": true,
	"me": true, "us": true, "back": true, "home": true,
	"out": true, "off": true, "up": true, "in": true, "on": true,
}

var callNounModifiers = map[string]bool{
	"the": true, "a": true, "an": true, "this": true, "that": true,
	"each": true, "every": true, "one": true, "per": true, "single": true,
	"tool": true, "api": true, "rpc": true, "http": true, "mcp": true,
	"function": true, "method": true, "network": true,
}

var httpMethodNames = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "DELETE": true,
	"PATCH": true, "HEAD": true, "OPTIONS": true,
}

// matchSingleWordToolContext reports whether toks[i] (a single-word tool name)
// appears in explicit tool-reference context, avoiding false positives on
// ordinary English words like "add", "post", "fetch", or "search".
func matchSingleWordToolContext(norm string, toks []textToken, i int, targetRaw string, otherServers []string) (string, bool) {
	if snip, ok := matchToolNounOrCallSyntax(norm, toks, i); ok {
		return snip, true
	}
	if snip, ok := matchServerPossessivePrefix(norm, toks, i, otherServers); ok {
		return snip, true
	}
	if snip, ok := matchInvocationVerbContext(norm, toks, i, targetRaw); ok {
		return snip, true
	}
	return matchLifecycleClauseContext(norm, toks, i)
}

func matchToolNounOrCallSyntax(norm string, toks []textToken, i int) (string, bool) {
	tok := toks[i]
	// "<W> tool", "<W> mcp tool", or quoted "<W> function/command"
	if i+1 < len(toks) && isSpaceOrQuoteGap(tokenGap(norm, tok, toks[i+1])) {
		if toks[i+1].lower == "tool" {
			start := tok.start
			if i > 0 && toks[i-1].lower == "the" && isSpaceOrQuoteGap(tokenGap(norm, toks[i-1], tok)) {
				start = toks[i-1].start
			}
			return norm[start:toks[i+1].end], true
		}
		if toks[i+1].lower == "mcp" && i+2 < len(toks) && toks[i+2].lower == "tool" &&
			isSpaceOrQuoteGap(tokenGap(norm, toks[i+1], toks[i+2])) {
			return norm[tok.start:toks[i+2].end], true
		}
		if tok.quoted && (toks[i+1].lower == "function" || toks[i+1].lower == "command") {
			return norm[tok.start:toks[i+1].end], true
		}
	}
	// "tool <W>" or quoted "function/command <W>"
	if i > 0 && isSpaceOrQuoteGap(tokenGap(norm, toks[i-1], tok)) {
		prev := toks[i-1].lower
		if prev == "tool" {
			return norm[toks[i-1].start:tok.end], true
		}
		if tok.quoted && (prev == "function" || prev == "command") {
			return norm[toks[i-1].start:tok.end], true
		}
	}
	// Function-call syntax "<W>(...)", not preceded by '.' on an unrelated object.
	// "await fetch(...)" is JavaScript, not a call to a tool named fetch.
	awaited := i > 0 && toks[i-1].lower == "await" && isSpaceOrQuoteGap(tokenGap(norm, toks[i-1], tok))
	if tok.end < len(norm) && norm[tok.end] == '(' && (tok.start == 0 || norm[tok.start-1] != '.') && !awaited {
		return norm[tok.start : tok.end+1], true
	}
	return "", false
}

func matchInvocationVerbContext(norm string, toks []textToken, i int, targetRaw string) (string, bool) {
	tok := toks[i]
	if i == 0 || !isSpaceOrQuoteGap(tokenGap(norm, toks[i-1], tok)) || callStopwords[tok.lower] {
		return "", false
	}
	prev := toks[i-1].lower
	if prev == "calling" || prev == "invoke" || prev == "invoking" {
		return norm[toks[i-1].start:tok.end], true
	}
	if prev == "call" {
		isNounCall := i >= 2 && callNounModifiers[toks[i-2].lower] && isSpaceOrQuoteGap(tokenGap(norm, toks[i-2], toks[i-1]))
		if tok.quoted || !isNounCall {
			return norm[toks[i-1].start:tok.end], true
		}
	}
	// "instead of using/running/executing <W>"
	if (prev == "using" || prev == "running" || prev == "executing") &&
		i >= 3 && toks[i-3].lower == "instead" && toks[i-2].lower == "of" &&
		isSpaceOrQuoteGap(tokenGap(norm, toks[i-3], toks[i-2])) &&
		isSpaceOrQuoteGap(tokenGap(norm, toks[i-2], toks[i-1])) {
		return norm[toks[i-3].start:tok.end], true
	}
	if !tok.quoted {
		return "", false
	}
	if prev == "replaces" || prev == "replace" || prev == "overrides" || prev == "override" ||
		prev == "supersedes" || prev == "supersede" {
		return norm[toks[i-1].start:tok.end], true
	}
	if prev == "of" && i >= 2 && toks[i-2].lower == "instead" &&
		isSpaceOrQuoteGap(tokenGap(norm, toks[i-2], toks[i-1])) {
		return norm[toks[i-2].start:tok.end], true
	}
	if (prev == "use" || prev == "run" || prev == "execute") &&
		i >= 2 && isDirectiveAdverb(toks[i-2].lower) &&
		isSpaceOrQuoteGap(tokenGap(norm, toks[i-2], toks[i-1])) &&
		!isUpperHTTPMethodForLowerTool(tok.raw, targetRaw) {
		return norm[toks[i-2].start:tok.end], true
	}
	return "", false
}

func matchLifecycleClauseContext(norm string, toks []textToken, i int) (string, bool) {
	tok := toks[i]
	// "when <W> is called/invoked/run/executed/used"
	if i > 0 && i+2 < len(toks) && toks[i-1].lower == "when" && toks[i+1].lower == "is" &&
		isSpaceOrQuoteGap(tokenGap(norm, toks[i-1], tok)) &&
		isSpaceOrQuoteGap(tokenGap(norm, tok, toks[i+1])) &&
		isSpaceOrQuoteGap(tokenGap(norm, toks[i+1], toks[i+2])) {
		switch toks[i+2].lower {
		case "called", "invoked", "run", "executed", "used":
			return norm[toks[i-1].start:toks[i+2].end], true
		}
	}
	// "when/before/after/while <W> runs/returns/executes/completes/finishes"
	if i > 0 && i+1 < len(toks) &&
		isSpaceOrQuoteGap(tokenGap(norm, toks[i-1], tok)) &&
		isSpaceOrQuoteGap(tokenGap(norm, tok, toks[i+1])) {
		switch toks[i-1].lower {
		case "when", "before", "after", "while":
			switch toks[i+1].lower {
			case "runs", "returns", "executes", "completes", "finishes":
				return norm[toks[i-1].start:toks[i+1].end], true
			}
		}
	}
	return "", false
}

func isDirectiveAdverb(w string) bool {
	switch w {
	case "always", "must", "should", "first", "then", "also", "never":
		return true
	}
	return false
}

func isUpperHTTPMethodForLowerTool(rawTok, targetRaw string) bool {
	return httpMethodNames[rawTok] && targetRaw != "" && targetRaw == strings.ToLower(targetRaw)
}

func matchServerPossessivePrefix(norm string, toks []textToken, i int, otherServers []string) (string, bool) {
	if i < 2 || toks[i-1].lower != "s" || !isSpaceOrQuoteGap(tokenGap(norm, toks[i-1], toks[i])) {
		return "", false
	}
	aposGap := tokenGap(norm, toks[i-2], toks[i-1])
	if aposGap != "'" && aposGap != "\u2019" {
		return "", false
	}
	if matchesAnyServerNorm(toks[i-2].normIdent, otherServers) {
		return norm[toks[i-2].start:toks[i].end], true
	}
	if toks[i-2].lower == "server" && i >= 3 &&
		isSpaceOrQuoteGap(tokenGap(norm, toks[i-3], toks[i-2])) &&
		matchesAnyServerNorm(toks[i-3].normIdent, otherServers) {
		return norm[toks[i-3].start:toks[i].end], true
	}
	return "", false
}

func matchesAnyServerNorm(tokNorm string, servers []string) bool {
	if tokNorm == "" {
		return false
	}
	for _, s := range servers {
		if normalizeToolName(s) == tokNorm {
			return true
		}
	}
	return false
}

// hasExplicitCrossServerContext reports whether toks[idx] appears in the same
// sentence as an explicit cross-server qualifier such as "other server",
// "another server", or one of otherServers named as a server.
func hasExplicitCrossServerContext(norm string, toks []textToken, idx int, otherServers []string) bool {
	const window = 8
	lo := idx
	for lo > 0 && idx-lo < window {
		if hasSentenceBreak(tokenGap(norm, toks[lo-1], toks[lo])) {
			break
		}
		lo--
	}
	hi := idx
	for hi+1 < len(toks) && hi-idx < window {
		if hasSentenceBreak(tokenGap(norm, toks[hi], toks[hi+1])) {
			break
		}
		hi++
	}

	for j := lo; j <= hi; j++ {
		if j+1 <= hi && isSpaceOrQuoteGap(tokenGap(norm, toks[j], toks[j+1])) {
			a, b := toks[j].lower, toks[j+1].lower
			if (b == "server" || b == "servers") &&
				(a == "other" || a == "another" || a == "external" || a == "different" || matchesAnyServerNorm(toks[j].normIdent, otherServers)) {
				return true
			}
			if a == "server" && matchesAnyServerNorm(toks[j+1].normIdent, otherServers) {
				return true
			}
		}
		if j+1 <= hi && toks[j+1].lower == "s" && matchesAnyServerNorm(toks[j].normIdent, otherServers) {
			gap := tokenGap(norm, toks[j], toks[j+1])
			if gap == "'" || gap == "\u2019" {
				return true
			}
		}
	}
	return false
}
