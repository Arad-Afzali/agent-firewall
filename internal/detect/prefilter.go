package detect

import (
	"regexp"
	"strings"
)

// matchStart says where a match of a pattern can start, relative to one of the
// pattern's literals.
type matchStart int

const (
	// atWord: the pattern starts with \b and then one of the literals.
	atWord matchStart = iota
	// atLiteral: the pattern starts with one of the literals.
	atLiteral
	// afterSeparator: the pattern starts with (?:^|[...]), where the class is
	// ASCII only, and then one of the literals.
	afterSeparator
	// anywhere: every match contains one of the literals, not at its start.
	anywhere
)

// literalPattern is a case-insensitive pattern with the literals it cannot
// match without. Literals are lower-case ASCII. A literal missing here is a
// missed detection, so TestPatternSetMatchesPlain generates matches of every
// branch of every pattern.
type literalPattern struct {
	expr     string // without the (?i)
	start    matchStart
	literals []string
}

// patternSet finds the first pattern of a list that matches a text. The result
// is the same as running the patterns one after another, but a pattern only
// runs where one of its literals is: Go's regexp has no literal prefilter for
// (?i) patterns and reads about 40 MB per second for each of them.
type patternSet struct {
	plain    []*regexp.Regexp // the patterns as written
	anchored []*regexp.Regexp // the same, matching only at the start of the text
	triggers [256][]trigger   // by first byte, both letter cases
}

type trigger struct {
	pattern int
	start   matchStart
	literal string
}

func newPatternSet(patterns []literalPattern) *patternSet {
	s := &patternSet{}
	for i, p := range patterns {
		s.plain = append(s.plain, regexp.MustCompile(`(?i)`+p.expr))
		s.anchored = append(s.anchored, regexp.MustCompile(`(?i)\A(?:`+p.expr+`)`))
		for _, lit := range p.literals {
			t := trigger{pattern: i, start: p.start, literal: lit}
			lower := lit[0]
			s.triggers[lower] = append(s.triggers[lower], t)
			if upper := upperASCII(lower); upper != lower {
				s.triggers[upper] = append(s.triggers[upper], t)
			}
		}
	}
	return s
}

// find returns the leftmost match of the first pattern that matches text.
func (s *patternSet) find(text string) (string, bool) {
	// The only non-ASCII characters that (?i) treats as ASCII letters are the
	// long s and the Kelvin sign. Normalize replaces both, so this is only for
	// text that did not go through it.
	if strings.Contains(text, "\u017f") || strings.Contains(text, "\u212a") {
		return s.findPlain(text)
	}
	best, match := len(s.plain), ""
	searched := make([]bool, len(s.plain)) // anywhere patterns that already ran
	prevWord := false
	for i := 0; i < len(text) && best > 0; i++ {
		wordStart := !prevWord
		prevWord = isWordByte(text[i])
		for _, t := range s.triggers[text[i]] {
			if t.pattern >= best || searched[t.pattern] ||
				(t.start == atWord && !wordStart) || !hasPrefixFold(text[i:], t.literal) {
				continue
			}
			var m string
			switch {
			case t.start == anywhere:
				searched[t.pattern] = true
				m = s.plain[t.pattern].FindString(text)
			case t.start == afterSeparator && i > 0:
				// ^ also holds at i-1 here, but the literal is not there.
				m = s.anchored[t.pattern].FindString(text[i-1:])
			default:
				m = s.anchored[t.pattern].FindString(text[i:])
			}
			if m != "" {
				best, match = t.pattern, m
			}
		}
	}
	return match, match != ""
}

// findPlain is find without the literals.
func (s *patternSet) findPlain(text string) (string, bool) {
	for _, re := range s.plain {
		if m := re.FindString(text); m != "" {
			return m, true
		}
	}
	return "", false
}

// hasPrefixFold reports whether s starts with prefix, which is lower-case
// ASCII, in any letter case.
func hasPrefixFold(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if s[i] != prefix[i] && s[i] != upperASCII(prefix[i]) {
			return false
		}
	}
	return true
}

func upperASCII(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - 'a' + 'A'
	}
	return c
}
