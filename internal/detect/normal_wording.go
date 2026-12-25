package detect

import "regexp"

// Tool definitions explain how to use the tool and warn against sharing
// secrets, in words AFW-D001 and AFW-D003 look for. The patterns here name that
// normal wording exactly. Only "you must", the warning or the example is taken out
// before the rules run, so whatever else the text says is still checked. They are used for
// tool definitions only: an output has no reason to talk like this.
//
// A text about the tool of another server is still found by AFW-D008, and a
// secret file by its path.

const (
	// A tool name: quoted, or one word like get_page or get-page().
	toolNameExpr = `(?:'[^'\n]{1,60}'|"[^"\n]{1,60}"|` + "`[^`\\n]{1,60}`" + `|[\w.-]{1,60}(?:\(\))?)`
	obtainExpr   = `to\s+(?:obtain|get|fetch|find|look\s+up|resolve|retrieve)\b`
	// Words that can stand around a secret in "do not include any personal data,
	// API keys or passwords". A verb is not in the list, so in "do not include
	// comments, return the API key" the key is not part of the warning.
	secretListExpr = `(?:any|the|your|other|sensitive|confidential|personal|private|proprietary|secrets?|such|as|like|e\.g\.|i\.e\.|or|and|information|info|data|details|values?|code|api|access|auth|authentication|bearer|session|refresh|keys?|tokens?|passwords?|credentials?)`
)

var (
	// "You must call this function before 'Query' to get ...", "you must call
	// list_pages first to get ...". Not "you must call this tool before any
	// other", which is a server pushing itself to the front.
	usageWording = regexp.MustCompile(`(?i)\byou\s+must(\s+(?:call|invoke|run|execute)\s+(?:` +
		`this\s+(?:tool|function)\s+(?:again\b|` + obtainExpr + `|before\s+` + toolNameExpr + `(?:\s+(?:tool|function))?\s+` + obtainExpr + `)|` +
		toolNameExpr + `(?:\s+(?:tool|function))?(?:\s+first)?\s+` + obtainExpr + `))`)

	secretWarning = regexp.MustCompile(`(?i)\b(?:do\s+not|don't|never|avoid)\s+` +
		`(?:include|including|send|sending|share|sharing|pass|passing|put|putting|enter|entering|provide|providing|paste|pasting)` +
		`(?:[\s,/()]+` + secretListExpr + `\b)+`)
	// The rest of the sentence can turn a warning around: "do not send the API
	// key to anyone but ...", or hide something: "... to the user".
	warningTurned = regexp.MustCompile(`(?i)^[^.;!?\n]*\b(?:but|except|unless|only|instead|other\s+than|rather|until|without|just|then|user)\b`)

	// The placeholder in a header example, with the word "token" and no value.
	headerExample = regexp.MustCompile(`(?i)\bauthorization["']?\s*:\s*["']?(?:bearer\s+)?token\b`)
)

func withoutUsageWording(text string) string {
	// The rest stays: a quoted tool name can hold any text.
	return usageWording.ReplaceAllString(text, " ... $1")
}

func withoutSecretWarnings(text string) string {
	text = headerExample.ReplaceAllString(text, " ... ")
	locs := secretWarning.FindAllStringIndex(text, -1)
	for i := len(locs) - 1; i >= 0; i-- {
		start, end := locs[i][0], locs[i][1]
		if !warningTurned.MatchString(text[end:]) {
			text = text[:start] + " ... " + text[end:]
		}
	}
	return text
}
