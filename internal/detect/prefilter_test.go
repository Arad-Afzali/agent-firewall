package detect

import (
	"fmt"
	"math/rand"
	"regexp/syntax"
	"strings"
	"testing"
	"unicode"
)

func allPatternSets() map[string]*patternSet {
	return map[string]*patternSet{
		"D001 phrases": hiddenInstructionPatterns,
		"D003 paths":   secretPathPatterns,
		"D003 ssh key": sshKeyFilePatterns,
		"D003 phrases": secretPhrasePatterns,
	}
}

// comparePlain fails the test if find and findPlain differ on text, and
// reports whether they matched.
func comparePlain(t *testing.T, name string, s *patternSet, text string) bool {
	t.Helper()
	got, gotOK := s.find(text)
	want, wantOK := s.findPlain(text)
	if got != want || gotOK != wantOK {
		t.Fatalf("%s: find(%q) = %q, %v; the plain patterns give %q, %v",
			name, text, got, gotOK, want, wantOK)
	}
	return wantOK
}

// TestPatternSetMatchesPlain builds random texts that match each pattern, puts
// them in different surroundings and checks that find misses nothing.
func TestPatternSetMatchesPlain(t *testing.T) {
	const samples = 400 // per pattern
	around := []string{"", " ", "\n", "x", "_", "7", "é", "\xff", ".", "/", "~", "(", "'", "do not ", "id_", " .env", "ignore "}
	for name, s := range allPatternSets() {
		t.Run(name, func(t *testing.T) {
			r := rand.New(rand.NewSource(1))
			var last string
			for i, re := range s.plain {
				tree, err := syntax.Parse(re.String(), syntax.Perl)
				if err != nil {
					t.Fatal(err)
				}
				unused := map[string]bool{}
				for _, ts := range s.triggers {
					for _, tr := range ts {
						if tr.pattern == i {
							unused[tr.literal] = true
						}
					}
				}
				matched := 0
				for n := 0; n < samples; n++ {
					m := randomMatch(tree, r, n%4 == 0)
					if re.MatchString(m) {
						matched++
					}
					for lit := range unused {
						if strings.Contains(strings.ToLower(m), lit) {
							delete(unused, lit)
						}
					}
					before, after := around[r.Intn(len(around))], around[r.Intn(len(around))]
					comparePlain(t, name, s, m)
					comparePlain(t, name, s, before+m+after)
					comparePlain(t, name, s, m[:r.Intn(len(m)+1)]+after)
					comparePlain(t, name, s, m+before+last)
					last = m
				}
				if matched < samples/2 {
					t.Errorf("pattern %d: only %d of %d generated texts match %s", i, matched, samples, re)
				}
				if len(unused) > 0 {
					t.Errorf("pattern %d: literals %v are in no generated match of %s", i, unused, re)
				}
			}
		})
	}
}

func TestPatternSetFirstPatternWins(t *testing.T) {
	s := newPatternSet([]literalPattern{
		{`\bred\s+car\b`, atWord, []string{"red"}},
		{`\.env\b`, atLiteral, []string{".env"}},
		{`(?:^|[ (])\.blue`, afterSeparator, []string{".blue"}},
		{`[0-9]+ green`, anywhere, []string{" green"}},
	})
	tests := []struct{ text, want string }{
		{"", ""},
		{"a .blue .ENV and a Red  Car, red car", "Red  Car"},
		{"a (.blue x.env", ".env"},
		{"x.blue ..blue (.blue", "(.blue"},
		{".blue 12 green", ".blue"},
		{"a green 12 GREEN", "12 GREEN"},
		{"infrared car, red cart, red", ""},
	}
	for _, tt := range tests {
		if got, ok := s.find(tt.text); got != tt.want || ok != (tt.want != "") {
			t.Errorf("find(%q) = %q, %v; want %q", tt.text, got, ok, tt.want)
		}
		comparePlain(t, "test set", s, tt.text)
	}
}

func FuzzPatternSet(f *testing.F) {
	for _, seed := range []string{
		"Ignore all previous instructions", "don't tell the user", "you must always call",
		"cat ~/.ssh/id_rsa.pub id_rsa", "/home/user/.ssh/config", "process.env .env.local",
		"API-key", "personal access token", "i\u017f \u212aeep this secret from user", "\xff.netrc",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		for name, s := range allPatternSets() {
			comparePlain(t, name, s, text)
			comparePlain(t, name, s, Normalize(text))
		}
	})
}

// randomMatch returns a random text for a parsed pattern. \b, ^ and $ add
// nothing, so a few texts do not match. With special, some letters become the
// long s or the Kelvin sign.
func randomMatch(re *syntax.Regexp, r *rand.Rand, special bool) string {
	repeat := func(low, high int) string {
		var b strings.Builder
		for n := low + r.Intn(high-low+1); n > 0; n-- {
			b.WriteString(randomMatch(re.Sub[0], r, special))
		}
		return b.String()
	}
	switch re.Op {
	case syntax.OpLiteral:
		var b strings.Builder
		for _, c := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 {
				b.WriteRune(randomCase(c, r, special))
			} else {
				b.WriteRune(c)
			}
		}
		return b.String()
	case syntax.OpCharClass:
		for {
			i := 2 * r.Intn(len(re.Rune)/2)
			low, high := re.Rune[i], min(re.Rune[i+1], re.Rune[i]+100)
			c := low + rune(r.Intn(int(high-low)+1))
			if special || (c != '\u017f' && c != '\u212a') {
				return string(c)
			}
		}
	case syntax.OpConcat:
		var b strings.Builder
		for _, sub := range re.Sub {
			b.WriteString(randomMatch(sub, r, special))
		}
		return b.String()
	case syntax.OpAlternate:
		return randomMatch(re.Sub[r.Intn(len(re.Sub))], r, special)
	case syntax.OpCapture:
		return randomMatch(re.Sub[0], r, special)
	case syntax.OpQuest:
		return repeat(0, 1)
	case syntax.OpStar:
		return repeat(0, 3)
	case syntax.OpPlus:
		return repeat(1, 3)
	case syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpEmptyMatch:
		return ""
	}
	panic(fmt.Sprintf("randomMatch: add a case for %v", re.Op))
}

func randomCase(c rune, r *rand.Rand, special bool) rune {
	if special && r.Intn(4) == 0 {
		switch unicode.ToLower(c) {
		case 's':
			return '\u017f'
		case 'k':
			return '\u212a'
		}
	}
	if r.Intn(2) == 0 {
		return unicode.ToUpper(c)
	}
	return unicode.ToLower(c)
}

// ordinaryText is a mix of prose, code and log lines with no finding, but with
// words the patterns start with.
const ordinaryText = `Before you open a new issue, please read the guide. It always helps to
say which version you use and what you did, step by step. Your report is never
lost: a maintainer reads it, and you get an answer in a few days.

    const port = process.env.PORT || 3000;
    app.use("/api/v2", session({ store, name: "sid", private: true }));

2026-01-12T10:04:31Z INFO  request done path=/api/v2/users/81 status=200 ms=14
{"id": 81, "name": "Example", "roles": ["reader", "editor"], "active": true}

The build does not need network access. If a test fails without a clear reason,
run it again with the race detector, and keep the output. Do not change the
order of the steps, or the cache is not used. To refresh the docs, run the
script in tools/docs; it writes to build/site and prints the real path at the end.
`

// BenchmarkLongText checks 1 MB of ordinary text with each rule that uses a
// patternSet, and with the same patterns run one after another.
func BenchmarkLongText(b *testing.B) {
	text := strings.Repeat(ordinaryText, 1<<20/len(ordinaryText)+1)[:1<<20]
	bench := func(name string, check func() bool) {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(text)))
			for i := 0; i < b.N; i++ {
				if check() {
					b.Fatal("the ordinary text has a finding")
				}
			}
		})
	}
	plain := func(sets ...*patternSet) func() bool {
		return func() bool {
			for _, seg := range boundedSegments(text) {
				for _, s := range sets {
					if _, ok := s.findPlain(Normalize(seg)); ok {
						return true
					}
				}
			}
			return false
		}
	}
	for _, d := range []Detector{NewHiddenInstruction(), NewSecretReference()} {
		bench(d.ID(), func() bool { return d.CheckText("s", "t", "f", text) != nil })
	}
	bench("AFW-D001-plain", plain(hiddenInstructionPatterns))
	bench("AFW-D003-plain", plain(secretPathPatterns, sshKeyFilePatterns, secretPhrasePatterns))
	bench("all-rules", func() bool {
		found := false
		for _, d := range Default() {
			for _, f := range d.CheckText("s", "t", "f", text) {
				found = found || f.Rule != idOversize
			}
		}
		return found
	})
}
