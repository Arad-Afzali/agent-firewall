package proxy

import (
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Arad-Afzali/agent-firewall/internal/audit"
	"github.com/Arad-Afzali/agent-firewall/internal/detect"
	"github.com/Arad-Afzali/agent-firewall/internal/mcp"
	"github.com/Arad-Afzali/agent-firewall/internal/pin"
)

// peerNames reads the tools that other servers pinned in afw.lock. Each server
// has its own proxy, and the lock file is what they all share.
type peerNames struct {
	path   string
	server string

	mu      sync.Mutex
	info    fs.FileInfo                  // of the file read last
	version int                          // grows with each new content
	tools   map[string]map[string]string // server -> tool -> hash
}

// load returns the tools of the other servers and the version of that answer.
// It reads the file only when it has changed. A lock file that cannot be read
// keeps the last answer: the pin inspector hides every tool in that case.
func (p *peerNames) load() (map[string]map[string]string, int) {
	if p.path == "" {
		return nil, 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// Before reading: a write in between is then seen by the next load.
	info, err := os.Stat(p.path)
	if err != nil || p.info != nil && os.SameFile(info, p.info) &&
		info.Size() == p.info.Size() && info.ModTime().Equal(p.info.ModTime()) {
		return p.tools, p.version
	}
	file, err := pin.Load(p.path)
	if err != nil {
		return p.tools, p.version
	}
	tools := make(map[string]map[string]string, len(file.Servers))
	for name, srv := range file.Servers {
		if name != p.server {
			tools[name] = srv.Tools
		}
	}
	p.info, p.tools = info, tools
	p.version++
	return p.tools, p.version
}

// comparer returns the check of one tool of the list own against the tools of
// the other servers. A server that pinned exactly the same definition is the
// same program under a second name, or a copy with nothing added, so its names
// are not held against the text. The shared name is still reported.
func (f *FlowInspector) comparer(others map[string]map[string]string, own []mcp.Tool) func(mcp.Tool) []detect.Finding {
	if len(others) == 0 {
		return func(mcp.Tool) []detect.Finding { return nil }
	}
	cache := map[string]*detect.Peers{}
	peersWithout := func(skip []string) *detect.Peers {
		key := strings.Join(skip, "\x00")
		if p := cache[key]; p != nil {
			return p
		}
		names := make(map[string][]string, len(others))
		for srv, tools := range others {
			if slices.Contains(skip, srv) {
				continue
			}
			for name := range tools {
				names[srv] = append(names[srv], name)
			}
		}
		cache[key] = detect.NewPeers(f.cfg.Server, own, names)
		return cache[key]
	}
	return func(t mcp.Tool) []detect.Finding {
		var twins []string
		if hash, err := pin.Hash(t); err == nil {
			for srv, tools := range others {
				if tools[t.Name] == hash {
					twins = append(twins, srv)
				}
			}
			slices.Sort(twins)
		}
		findings := peersWithout(twins).Check(t)
		for _, srv := range twins {
			findings = append(findings, detect.SameDefinition(f.cfg.Server, t.Name, srv))
		}
		f.flagFindings(t.Name, findings)
		return findings
	}
}

// flagFindings logs once per tool and rule what is reported but does not hide.
func (f *FlowInspector) flagFindings(tool string, findings []detect.Finding) {
	for _, hit := range findings {
		if hit.Severity >= f.hideAt {
			continue
		}
		key := tool + "\x00" + hit.Rule
		f.mu.Lock()
		seen := f.flagged[key]
		f.flagged[key] = true
		f.mu.Unlock()
		if seen {
			continue
		}
		f.logEvent(audit.Event{
			Event:    "list.flag",
			Tool:     tool,
			Rule:     hit.Rule,
			Evidence: hit.Evidence,
			Detail:   fmt.Sprintf("field %s: %s", sanitizeField(hit.Field, 80), hit.Message),
		})
		f.warn("tool %s of %s: %s (%s)",
			strconv.Quote(pin.Sanitize(tool, 80)), strconv.Quote(pin.Sanitize(f.cfg.Server, 80)), hit.Message, hit.Rule)
	}
}

// withEarlierTools adds the tools of earlier lists to listed. A list may come in
// pages, and a text about a tool of another page is about the server's own tool.
func (f *FlowInspector) withEarlierTools(listed []mcp.Tool) []mcp.Tool {
	own := slices.Clone(listed)
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, e := range f.tools {
		own = append(own, e.tool)
	}
	return own
}

// compareAgain compares a listed tool with the other servers once more if they
// have pinned something since. The servers start in any order, so the server
// that is copied may list its tools after the copy.
func (f *FlowInspector) compareAgain(name string) {
	others, version := f.peers.load()
	f.mu.RLock()
	entry, listed := f.tools[name]
	stale := listed && !entry.hidden && entry.names != version
	f.mu.RUnlock()
	if !stale {
		return
	}
	hits := f.dedupHidingFindings(f.comparer(others, f.withEarlierTools(nil))(entry.tool))
	if f.storeComparison(name, entry.list, version, len(hits) > 0) && len(hits) > 0 {
		f.reportHiddenTool(name, hits)
	}
}

// storeComparison keeps the result for the tool of the given list. A newer list
// may have replaced it meanwhile, and that one was compared on its own.
func (f *FlowInspector) storeComparison(name string, list, version int, hide bool) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	entry := f.tools[name]
	if entry.list != list {
		return false
	}
	entry.names, entry.hidden = version, entry.hidden || hide
	f.tools[name] = entry
	return true
}
