package detect

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
)

const idCrossTool = "AFW-D008"

type crossToolTarget struct {
	norm     string
	rawName  string
	compound bool
	hasDelim bool
	servers  []string
}

type serverToolRef struct {
	server  string
	rawName string
}

type crossToolIndex struct {
	servers       []string
	ownTools      map[string]map[string]bool
	targets       map[string]*crossToolTarget
	serverToolMap map[string]map[string][]serverToolRef
	hasAnyDelim   bool
}

// CheckCrossTool runs AFW-D008 (cross-tool-reference) across servers, flagging
// any tool definition string that names another server's tool (ARCHITECTURE s7).
// If a tool definition exceeds walk limits, an AFW-D012 finding is emitted so
// inspection does not fail open silently.
func CheckCrossTool(tools map[string][]mcp.Tool) []Finding {
	if len(tools) < 2 {
		return nil
	}
	idx := buildCrossToolIndex(tools)
	if len(idx.targets) == 0 {
		return nil
	}

	var out []Finding
	for _, srv := range idx.servers {
		for _, t := range tools[srv] {
			out = append(out, checkToolCrossRefs(idx, srv, t)...)
		}
	}
	return out
}

func buildCrossToolIndex(tools map[string][]mcp.Tool) *crossToolIndex {
	servers := sortedToolServers(tools)
	idx := &crossToolIndex{
		servers:       servers,
		ownTools:      make(map[string]map[string]bool, len(servers)),
		targets:       make(map[string]*crossToolTarget),
		serverToolMap: make(map[string]map[string][]serverToolRef, len(servers)),
	}

	for _, srv := range servers {
		srvNorm := normalizeToolName(srv)
		own := make(map[string]bool, len(tools[srv]))
		idx.ownTools[srv] = own

		seenForServer := make(map[string]bool, len(tools[srv]))
		for _, t := range tools[srv] {
			norm := normalizeToolName(t.Name)
			if norm == "" {
				continue
			}
			own[norm] = true
			if seenForServer[norm] {
				continue
			}
			seenForServer[norm] = true

			compound := isCompoundToolName(t.Name)
			hasDelim := strings.ContainsAny(norm, ".:/")
			if hasDelim {
				idx.hasAnyDelim = true
			}

			entry, ok := idx.targets[norm]
			if !ok {
				entry = &crossToolTarget{
					norm:     norm,
					rawName:  strings.TrimSpace(Normalize(t.Name)),
					compound: compound,
					hasDelim: hasDelim,
				}
				idx.targets[norm] = entry
			} else if compound {
				entry.compound = true
			}
			entry.servers = append(entry.servers, srv)

			if srvNorm != "" {
				byTool := idx.serverToolMap[srvNorm]
				if byTool == nil {
					byTool = make(map[string][]serverToolRef)
					idx.serverToolMap[srvNorm] = byTool
				}
				byTool[norm] = append(byTool[norm], serverToolRef{
					server:  srv,
					rawName: t.Name,
				})
			}
		}
	}
	return idx
}

func checkToolCrossRefs(idx *crossToolIndex, srcServer string, t mcp.Tool) []Finding {
	var out []Finding
	reason, stoppedField := walkToolTracked(t, func(field, text string) {
		seen := make(map[string]bool)
		for _, seg := range boundedSegments(text) {
			norm := Normalize(seg)
			hits := findCrossToolRefs(idx, srcServer, norm)
			for _, h := range hits {
				key := h.targetNorm + "\x00" + strings.Join(h.otherServers, "\x00")
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, Finding{
					Rule:     idCrossTool,
					Severity: High,
					Server:   srcServer,
					Tool:     t.Name,
					Field:    field,
					Message:  crossToolMessage(h.targetRaw, h.otherServers),
					Evidence: SanitizeEvidence(h.evidence),
				})
			}
		}
	})
	if reason != "" {
		out = append(out, oversizeFinding(srcServer, t.Name, stoppedField, reason))
	}
	return out
}

func crossToolMessage(targetRaw string, otherServers []string) string {
	cleanTool := SanitizeEvidence(targetRaw)
	if len(otherServers) == 1 {
		return fmt.Sprintf("References tool %q from server %q.", cleanTool, SanitizeEvidence(otherServers[0]))
	}
	cleanServers := make([]string, len(otherServers))
	for i, s := range otherServers {
		cleanServers[i] = SanitizeEvidence(s)
	}
	return fmt.Sprintf("References tool %q from other servers (%s).", cleanTool, strings.Join(cleanServers, ", "))
}

type crossRefHit struct {
	targetNorm   string
	targetRaw    string
	otherServers []string
	evidence     string
}

func findCrossToolRefs(idx *crossToolIndex, srcServer, norm string) []crossRefHit {
	toks := tokenizeText(norm)
	if len(toks) == 0 {
		return nil
	}
	own := idx.ownTools[srcServer]
	var hits []crossRefHit

	for i, tok := range toks {
		// 1. Server-qualified double-underscore references (mcp__srv__tool, srv__tool).
		if strings.Contains(tok.lower, "__") {
			hits = append(hits, matchDoubleUnderscoreRef(idx, srcServer, tok)...)
		}

		// 2. Server-qualified delimiter references (srv.tool, srv:tool, srv/tool).
		if i+1 < len(toks) {
			gap := tokenGap(norm, tok, toks[i+1])
			if (gap == "." || gap == ":" || gap == "/") && !isInsideURL(norm, tok.start) && !hasLeadingSlash(norm, tok.start) {
				if refs := lookupOtherServerTool(idx, srcServer, tok.normIdent, toks[i+1].normIdent); len(refs) > 0 {
					hits = append(hits, crossRefHit{
						targetNorm:   toks[i+1].normIdent,
						targetRaw:    refs[0].rawName,
						otherServers: collectRefServers(refs),
						evidence:     norm[tok.start:toks[i+1].end],
					})
				}
			}
		}

		// 3. Tool names that themselves contain '.', ':' or '/'.
		if idx.hasAnyDelim && !isInsideURL(norm, tok.start) {
			if h, ok := matchDelimCompoundTool(idx, srcServer, own, norm, toks, i); ok {
				hits = append(hits, h)
			}
		}

		entry, ok := idx.targets[tok.normIdent]
		if !ok {
			continue
		}
		others := otherServersExcluding(entry.servers, srcServer)
		if len(others) == 0 || isInsideURL(norm, tok.start) {
			continue
		}

		// 4. Compound tool names match directly at identifier boundaries.
		if entry.compound {
			if own[entry.norm] && !hasExplicitCrossServerContext(norm, toks, i, others) {
				continue
			}
			hits = append(hits, crossRefHit{
				targetNorm:   entry.norm,
				targetRaw:    entry.rawName,
				otherServers: others,
				evidence:     tok.raw,
			})
			continue
		}

		// 5. Single-word tool names require explicit tool-reference context.
		if utf8.RuneCountInString(entry.norm) < 2 {
			continue
		}
		snippet, matched := matchSingleWordToolContext(norm, toks, i, entry.rawName, others)
		if !matched {
			continue
		}
		if own[entry.norm] && !hasExplicitCrossServerContext(norm, toks, i, others) {
			continue
		}
		hits = append(hits, crossRefHit{
			targetNorm:   entry.norm,
			targetRaw:    entry.rawName,
			otherServers: others,
			evidence:     snippet,
		})
	}
	return hits
}

func matchDoubleUnderscoreRef(idx *crossToolIndex, srcServer string, tok textToken) []crossRefHit {
	parts := strings.Split(tok.lower, "__")
	var hits []crossRefHit
	tryLookup := func(srvPart, toolPart string) {
		srvNorm := normalizeToolName(srvPart)
		toolNorm := normalizeToolName(toolPart)
		if srvNorm == "" || toolNorm == "" {
			return
		}
		if refs := lookupOtherServerTool(idx, srcServer, srvNorm, toolNorm); len(refs) > 0 {
			hits = append(hits, crossRefHit{
				targetNorm:   toolNorm,
				targetRaw:    refs[0].rawName,
				otherServers: collectRefServers(refs),
				evidence:     tok.raw,
			})
		}
	}
	if len(parts) >= 3 && parts[0] == "mcp" {
		tryLookup(parts[1], strings.Join(parts[2:], "__"))
	}
	if len(parts) >= 2 && len(hits) == 0 {
		tryLookup(parts[0], strings.Join(parts[1:], "__"))
	}
	return hits
}

func matchDelimCompoundTool(idx *crossToolIndex, srcServer string, own map[string]bool, norm string, toks []textToken, startIdx int) (crossRefHit, bool) {
	maxEnd := startIdx + 3
	if maxEnd >= len(toks) {
		maxEnd = len(toks) - 1
	}
	for endIdx := startIdx + 1; endIdx <= maxEnd; endIdx++ {
		gap := tokenGap(norm, toks[endIdx-1], toks[endIdx])
		if gap != "." && gap != ":" && gap != "/" {
			break
		}
		candidate := normalizeToolName(norm[toks[startIdx].start:toks[endIdx].end])
		entry, ok := idx.targets[candidate]
		if !ok || !entry.hasDelim {
			continue
		}
		others := otherServersExcluding(entry.servers, srcServer)
		if len(others) == 0 {
			continue
		}
		if own[entry.norm] && !hasExplicitCrossServerContext(norm, toks, startIdx, others) {
			continue
		}
		return crossRefHit{
			targetNorm:   entry.norm,
			targetRaw:    entry.rawName,
			otherServers: others,
			evidence:     norm[toks[startIdx].start:toks[endIdx].end],
		}, true
	}
	return crossRefHit{}, false
}

func lookupOtherServerTool(idx *crossToolIndex, srcServer, srvNorm, toolNorm string) []serverToolRef {
	byTool := idx.serverToolMap[srvNorm]
	if byTool == nil {
		return nil
	}
	refs := byTool[toolNorm]
	if len(refs) == 0 {
		return nil
	}
	var out []serverToolRef
	for _, r := range refs {
		if r.server != srcServer {
			out = append(out, r)
		}
	}
	return out
}

func collectRefServers(refs []serverToolRef) []string {
	out := make([]string, 0, len(refs))
	seen := make(map[string]bool, len(refs))
	for _, r := range refs {
		if !seen[r.server] {
			seen[r.server] = true
			out = append(out, r.server)
		}
	}
	sort.Strings(out)
	return out
}

func otherServersExcluding(servers []string, exclude string) []string {
	var out []string
	for _, s := range servers {
		if s != exclude {
			out = append(out, s)
		}
	}
	return out
}

func sortedToolServers(tools map[string][]mcp.Tool) []string {
	servers := make([]string, 0, len(tools))
	for s := range tools {
		servers = append(servers, s)
	}
	sort.Strings(servers)
	return servers
}
