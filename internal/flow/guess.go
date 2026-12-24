package flow

import (
	"encoding/json"
	"strings"
	"unicode"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

// Words in a tool name that suggest a label. The lists lean towards too many
// labels: one too many costs the user a question, one too few can cost data.
var nameWords = map[Label]map[string]bool{
	SinkEgress: words("send post publish push upload create update upsert insert put patch write edit " +
		"reply comment forward share tweet submit notify invite webhook execute run eval " +
		"navigate fetch download request browse crawl scrape http open"),
	SourceUntrusted: words("fetch browse crawl scrape navigate download search web page pages url urls http " +
		"email emails mail inbox message messages issue issues ticket tickets comment comments " +
		"thread threads channel channels review reviews post posts feed feeds news"),
	DataPrivate: words("read query select sql export file files email emails mail inbox message messages " +
		"calendar event events appointment appointments meeting meetings schedule schedules agenda availability " +
		"contact contacts password passwords secret secrets credential credentials token tokens " +
		"note notes document documents database history clipboard env"),
}

// Words in a parameter name that suggest a label. A URL is both: data can be
// sent in it, and an outsider writes what comes back.
var paramWords = map[Label]map[string]bool{
	SinkEgress:      words("url urls uri endpoint host webhook to recipient recipients cc bcc channel"),
	SourceUntrusted: words("url urls uri endpoint host webhook"),
	DataPrivate:     words("path paths file filename filepath directory folder sql"),
}

func words(list string) map[string]bool {
	set := make(map[string]bool)
	for _, w := range strings.Fields(list) {
		set[w] = true
	}
	return set
}

// guess finds labels for a tool that neither the policy nor the catalogue
// knows. It only adds: readOnlyHint, or openWorldHint set to false, are the
// server's own claims and never take a label away.
func guess(t mcp.Tool) map[Label]bool {
	set := make(map[Label]bool)
	addMatches(set, nameWords, t.Name)

	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if json.Unmarshal(t.InputSchema, &schema) == nil {
		for param := range schema.Properties {
			addMatches(set, paramWords, param)
		}
	}
	if t.Annotations != nil && t.Annotations.OpenWorldHint != nil && *t.Annotations.OpenWorldHint {
		set[SourceUntrusted] = true
		set[SinkEgress] = true
	}
	return set
}

func addMatches(set map[Label]bool, table map[Label]map[string]bool, name string) {
	for _, w := range splitWords(name) {
		for label, list := range table {
			if list[w] {
				set[label] = true
			}
		}
	}
}

// splitWords splits an identifier into lowercase words at _, -, ., /, :,
// whitespace and camelCase boundaries.
func splitWords(s string) []string {
	runes := []rune(s)
	var words []string
	start := -1

	flush := func(end int) {
		if start >= 0 && end > start {
			words = append(words, strings.ToLower(string(runes[start:end])))
		}
		start = -1
	}

	for i, r := range runes {
		if isSeparator(r) {
			flush(i)
			continue
		}
		if start < 0 {
			start = i
			continue
		}
		if unicode.IsUpper(r) && isCamelBoundary(runes, i) {
			flush(i)
			start = i
		}
	}
	flush(len(runes))
	return words
}

func isSeparator(r rune) bool {
	return r == '_' || r == '-' || r == '.' || r == '/' || r == ':' || unicode.IsSpace(r)
}

func isCamelBoundary(runes []rune, i int) bool {
	prev := runes[i-1]
	if !unicode.IsUpper(prev) {
		return true
	}
	// Split acronym runs before a new capitalized word (e.g. HTTPResponse ->
	// http, response), while keeping plural acronyms like URLs intact.
	if i+1 < len(runes) && unicode.IsLower(runes[i+1]) {
		if runes[i+1] == 's' && (i+2 == len(runes) || isSeparator(runes[i+2])) {
			return false
		}
		return true
	}
	return false
}
