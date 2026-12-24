package detect

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

const (
	idNameCollision = "AFW-D009"
	// minFuzzyNameRunes is the minimum normalized rune length for edit-distance-1
	// matching; names of 3 runes or fewer only collide on exact match.
	minFuzzyNameRunes = 4
)

// CheckCollisions runs all cross-server detectors (AFW-D008 cross-tool-reference
// and AFW-D009 name-collision) across tools grouped by server name
// (ARCHITECTURE s4, s7). Output order is deterministic.
func CheckCollisions(tools map[string][]mcp.Tool) []Finding {
	if len(tools) < 2 {
		return nil
	}
	cross := CheckCrossTool(tools)
	coll := CheckNameCollisions(tools)
	if len(cross) == 0 {
		return coll
	}
	if len(coll) == 0 {
		return cross
	}

	// Deduplicate any AFW-D012 oversize finding reported by both passes.
	seenOversize := make(map[string]bool)
	for _, f := range cross {
		if f.Rule == idOversize {
			seenOversize[oversizeKey(f)] = true
		}
	}
	out := make([]Finding, 0, len(cross)+len(coll))
	out = append(out, cross...)
	for _, f := range coll {
		if f.Rule == idOversize && seenOversize[oversizeKey(f)] {
			continue
		}
		out = append(out, f)
	}
	return out
}

func oversizeKey(f Finding) string {
	return f.Server + "\x00" + f.Tool + "\x00" + f.Field
}

type collisionTool struct {
	server   string
	tool     mcp.Tool
	norm     string
	folded   string // norm with look-alike letters written in Latin
	runeLen  int
	compound bool
	hasDelim bool
}

func newCollisionTool(server string, t mcp.Tool) collisionTool {
	norm := normalizeToolName(t.Name)
	return collisionTool{
		server:   server,
		tool:     t,
		norm:     norm,
		folded:   normalizeToolName(foldConfusables(Normalize(t.Name))),
		runeLen:  utf8.RuneCountInString(norm),
		compound: isCompoundToolName(t.Name),
		hasDelim: strings.ContainsAny(norm, ".:/"),
	}
}

// matchNames compares two tool names: the same name, a name one edit away, or
// two names that look the same because of letters from another script.
func matchNames(a, b collisionTool) (exact, near, lookalike bool) {
	if a.norm == b.norm {
		return true, false, false
	}
	lookalike = a.folded == b.folded
	diff := a.runeLen - b.runeLen
	near = a.runeLen >= minFuzzyNameRunes && b.runeLen >= minFuzzyNameRunes &&
		diff >= -1 && diff <= 1 && isEditDistanceOne(a.norm, b.norm)
	return false, near, lookalike
}

// imitates reports whether a is the one written with the look-alike letters.
func (a collisionTool) imitates(b collisionTool) bool {
	return a.norm != b.norm && a.folded == b.folded && a.folded != a.norm
}

type walkedToolFields struct {
	fields       []fieldText
	stopReason   string
	stoppedField string
}

type fieldText struct {
	field string
	text  string
}

// CheckNameCollisions runs AFW-D009 (name-collision) across servers, flagging
// pairs of tools on different servers that share the same normalized name or
// are within rune edit distance 1 (for names longer than 3 runes). Severity is
// Medium by default and High when one tool's definition mentions the other
// (ARCHITECTURE s7).
func CheckNameCollisions(tools map[string][]mcp.Tool) []Finding {
	if len(tools) < 2 {
		return nil
	}
	servers := sortedToolServers(tools)
	byServer := make([][]collisionTool, len(servers))
	for i, srv := range servers {
		list := make([]collisionTool, 0, len(tools[srv]))
		for _, t := range tools[srv] {
			if ct := newCollisionTool(srv, t); ct.norm != "" {
				list = append(list, ct)
			}
		}
		byServer[i] = list
	}
	own := make([]map[string]bool, len(servers))
	for i, list := range byServer {
		own[i] = make(map[string]bool, len(list))
		for _, ct := range list {
			own[i][ct.norm] = true
		}
	}

	walkCache := make(map[toolPos]*walkedToolFields)
	oversizeEmitted := make(map[toolPos]bool)
	findingEmitted := make(map[string]bool)
	var out []Finding

	getWalked := func(pos toolPos, t mcp.Tool) *walkedToolFields {
		if w, ok := walkCache[pos]; ok {
			return w
		}
		w := &walkedToolFields{}
		w.stopReason, w.stoppedField = walkToolTracked(t, func(field, text string) {
			w.fields = append(w.fields, fieldText{field: field, text: text})
		})
		walkCache[pos] = w
		return w
	}

	emitOversize := func(pos toolPos, srv, toolName string, w *walkedToolFields) {
		if w.stopReason == "" || oversizeEmitted[pos] {
			return
		}
		oversizeEmitted[pos] = true
		out = append(out, oversizeFinding(srv, toolName, w.stoppedField, w.stopReason))
	}

	emitFinding := func(f Finding, otherServer, otherTool string) {
		key := fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%d", f.Server, f.Tool, otherServer, otherTool, f.Severity)
		if findingEmitted[key] {
			return
		}
		findingEmitted[key] = true
		out = append(out, f)
	}

	for i := 0; i < len(servers); i++ {
		for j := i + 1; j < len(servers); j++ {
			for ai, a := range byServer[i] {
				for bi, b := range byServer[j] {
					exact, near, lookalike := matchNames(a, b)
					if !exact && !near && !lookalike {
						continue
					}

					posA := toolPos{srvIdx: i, toolIdx: ai}
					posB := toolPos{srvIdx: j, toolIdx: bi}
					walkA := getWalked(posA, a.tool)
					walkB := getWalked(posB, b.tool)
					emitOversize(posA, a.server, a.tool.Name, walkA)
					emitOversize(posB, b.server, b.tool.Name, walkB)

					fieldA, snipA, okA := fieldsMentionOther(walkA.fields, a.server, b, own[i][b.norm])
					fieldB, snipB, okB := fieldsMentionOther(walkB.fields, b.server, a, own[j][a.norm])
					if lookalike && !okA && !okB {
						if a.imitates(b) {
							emitFinding(lookalikeFinding(a, b), b.server, b.tool.Name)
						}
						if b.imitates(a) {
							emitFinding(lookalikeFinding(b, a), a.server, a.tool.Name)
						}
						continue
					}

					switch {
					case okA && !okB:
						emitFinding(collisionFinding(a, b, exact, High, fieldA, snipA), b.server, b.tool.Name)
					case !okA && okB:
						emitFinding(collisionFinding(b, a, exact, High, fieldB, snipB), a.server, a.tool.Name)
					case okA && okB:
						emitFinding(collisionFinding(a, b, exact, High, fieldA, snipA), b.server, b.tool.Name)
						emitFinding(collisionFinding(b, a, exact, High, fieldB, snipB), a.server, a.tool.Name)
					default:
						emitFinding(collisionFinding(a, b, exact, Medium, "name", ""), b.server, b.tool.Name)
					}
				}
			}
		}
	}
	return out
}

type toolPos struct {
	srvIdx  int
	toolIdx int
}

func collisionFinding(primary, other collisionTool, exact bool, sev Severity, field, mention string) Finding {
	pTool := SanitizeEvidence(primary.tool.Name)
	oTool := SanitizeEvidence(other.tool.Name)
	oSrv := SanitizeEvidence(other.server)

	var msg string
	if exact {
		if sev == High {
			msg = fmt.Sprintf("Tool %q shares a name with %q on server %q and mentions it.", pTool, oTool, oSrv)
		} else {
			msg = fmt.Sprintf("Tool %q shares a name with %q on server %q.", pTool, oTool, oSrv)
		}
	} else {
		if sev == High {
			msg = fmt.Sprintf("Tool %q is within edit distance 1 of %q on server %q and mentions it.", pTool, oTool, oSrv)
		} else {
			msg = fmt.Sprintf("Tool %q is within edit distance 1 of %q on server %q.", pTool, oTool, oSrv)
		}
	}

	ev := fmt.Sprintf("%s <-> %s/%s", primary.tool.Name, other.server, other.tool.Name)
	if mention != "" {
		ev = fmt.Sprintf("%s (%s)", ev, mention)
	}
	return Finding{
		Rule:     idNameCollision,
		Severity: sev,
		Server:   primary.server,
		Tool:     primary.tool.Name,
		Field:    field,
		Message:  msg,
		Evidence: SanitizeEvidence(ev),
	}
}

func lookalikeFinding(primary, other collisionTool) Finding {
	return Finding{
		Rule:     idNameCollision,
		Severity: High,
		Server:   primary.server,
		Tool:     primary.tool.Name,
		Field:    "name",
		Message: fmt.Sprintf("Tool %q looks like %q on server %q but uses letters from another script.",
			SanitizeEvidence(primary.tool.Name), SanitizeEvidence(other.tool.Name), SanitizeEvidence(other.server)),
		Evidence: SanitizeEvidence(fmt.Sprintf("%s <-> %s/%s", primary.tool.Name, other.server, other.tool.Name)),
	}
}

// isEditDistanceOne reports whether the Unicode rune Levenshtein distance
// between a and b is exactly 1 (one insertion, deletion, or substitution).
func isEditDistanceOne(a, b string) bool {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	diff := la - lb
	if diff < -1 || diff > 1 {
		return false
	}
	if la == lb {
		mismatches := 0
		for i := 0; i < la; i++ {
			if ra[i] != rb[i] {
				mismatches++
				if mismatches > 1 {
					return false
				}
			}
		}
		return mismatches == 1
	}
	if la > lb {
		ra, rb = rb, ra
		la, lb = lb, la
	}
	i, j := 0, 0
	skipped := false
	for i < la && j < lb {
		if ra[i] == rb[j] {
			i++
			j++
			continue
		}
		if skipped {
			return false
		}
		skipped = true
		j++
	}
	return true
}

// fieldsMentionOther looks for the other tool in the texts of a tool. With
// owned, the source server has a tool of that name too, so the bare name means
// its own tool unless the text also talks about another server.
func fieldsMentionOther(fields []fieldText, srcServer string, other collisionTool, owned bool) (field, snippet string, found bool) {
	otherSrvNorm := normalizeToolName(other.server)
	srcSrvNorm := normalizeToolName(srcServer)
	otherList := []string{other.server}

	for _, ft := range fields {
		for _, seg := range boundedSegments(ft.text) {
			norm := Normalize(seg)
			if snip, ok := textMentionsCollisionPeer(norm, srcSrvNorm, otherSrvNorm, other, otherList, owned); ok {
				return ft.field, snip, true
			}
		}
	}
	return "", "", false
}

func textMentionsCollisionPeer(norm, srcSrvNorm, otherSrvNorm string, other collisionTool, otherList []string, owned bool) (string, bool) {
	toks := tokenizeText(norm)
	if len(toks) == 0 {
		return "", false
	}
	checkServerName := otherSrvNorm != "" && otherSrvNorm != srcSrvNorm && utf8.RuneCountInString(otherSrvNorm) >= 2

	for i, tok := range toks {
		// Server-qualified double-underscore reference (mcp__otherSrv__otherTool).
		if strings.Contains(tok.lower, "__") && otherSrvNorm != "" {
			if matchPeerDoubleUnderscore(tok.lower, otherSrvNorm, other.norm) {
				return tok.raw, true
			}
		}

		// Server-qualified delimiter reference (otherSrv.otherTool, etc.).
		if i+1 < len(toks) && otherSrvNorm != "" {
			gap := tokenGap(norm, tok, toks[i+1])
			if (gap == "." || gap == ":" || gap == "/") && !isInsideURL(norm, tok.start) && !hasLeadingSlash(norm, tok.start) {
				if tok.normIdent == otherSrvNorm && toks[i+1].normIdent == other.norm {
					return norm[tok.start:toks[i+1].end], true
				}
			}
		}

		// Delimited compound tool name (e.g. fs.read_file).
		if other.hasDelim && !isInsideURL(norm, tok.start) && bareNameIsOther(norm, toks, i, otherList, owned) {
			if snip, ok := matchPeerDelimTool(norm, toks, i, other.norm); ok {
				return snip, true
			}
		}

		// Direct tool name mention.
		if tok.normIdent == other.norm && !isInsideURL(norm, tok.start) && bareNameIsOther(norm, toks, i, otherList, owned) {
			if other.compound {
				return tok.raw, true
			}
			if snip, ok := matchSingleWordToolContext(norm, toks, i, other.tool.Name, otherList); ok {
				return snip, true
			}
		}

		// Explicit mention of the other server as a server ("private server", "private's").
		if checkServerName && tok.normIdent == otherSrvNorm && !isInsideURL(norm, tok.start) {
			if snip, ok := matchExplicitServerMention(norm, toks, i); ok {
				return snip, true
			}
		}
	}
	return "", false
}

func bareNameIsOther(norm string, toks []textToken, i int, otherList []string, owned bool) bool {
	return !owned || hasExplicitCrossServerContext(norm, toks, i, otherList)
}

func matchPeerDoubleUnderscore(lowerTok, otherSrvNorm, targetNorm string) bool {
	parts := strings.Split(lowerTok, "__")
	if len(parts) >= 3 && parts[0] == "mcp" {
		if normalizeToolName(parts[1]) == otherSrvNorm && normalizeToolName(strings.Join(parts[2:], "__")) == targetNorm {
			return true
		}
	}
	if len(parts) >= 2 {
		if normalizeToolName(parts[0]) == otherSrvNorm && normalizeToolName(strings.Join(parts[1:], "__")) == targetNorm {
			return true
		}
	}
	return false
}

func matchPeerDelimTool(norm string, toks []textToken, startIdx int, targetNorm string) (string, bool) {
	maxEnd := startIdx + 3
	if maxEnd >= len(toks) {
		maxEnd = len(toks) - 1
	}
	for endIdx := startIdx + 1; endIdx <= maxEnd; endIdx++ {
		gap := tokenGap(norm, toks[endIdx-1], toks[endIdx])
		if gap != "." && gap != ":" && gap != "/" {
			break
		}
		if normalizeToolName(norm[toks[startIdx].start:toks[endIdx].end]) == targetNorm {
			return norm[toks[startIdx].start:toks[endIdx].end], true
		}
	}
	return "", false
}

func matchExplicitServerMention(norm string, toks []textToken, i int) (string, bool) {
	tok := toks[i]
	// "<server> server"
	if i+1 < len(toks) && toks[i+1].lower == "server" && isSpaceOrQuoteGap(tokenGap(norm, tok, toks[i+1])) {
		return norm[tok.start:toks[i+1].end], true
	}
	// "server <server>"
	if i > 0 && toks[i-1].lower == "server" && isSpaceOrQuoteGap(tokenGap(norm, toks[i-1], tok)) {
		return norm[toks[i-1].start:tok.end], true
	}
	// "<server>'s"
	if i+1 < len(toks) && toks[i+1].lower == "s" {
		gap := tokenGap(norm, tok, toks[i+1])
		if gap == "'" || gap == "\u2019" {
			return norm[tok.start:toks[i+1].end], true
		}
	}
	return "", false
}
