package clientcfg

import (
	"bytes"
	"encoding/json"
	"errors"
)

// EntryStatus describes what Wrap or Unwrap did (or would do) to a server entry.
type EntryStatus string

const (
	StatusWrapped      EntryStatus = "wrapped"
	StatusAlready      EntryStatus = "already"
	StatusRemote       EntryStatus = "remote"
	StatusSkipped      EntryStatus = "skipped"
	StatusProblem      EntryStatus = "problem"
	StatusUnwrapped    EntryStatus = "unwrapped"
	StatusStillWrapped EntryStatus = "still-wrapped"
)

// EntryResult reports the outcome for one server entry inside a config file.
type EntryResult struct {
	Path      []string
	Name      string
	Status    EntryStatus
	Command   string
	Args      []string
	AddedArgs bool
	Message   string
}

// RewriteResult is the outcome of a pure Wrap or Unwrap operation on config bytes.
type RewriteResult struct {
	Data    []byte
	Changed bool
	Entries []EntryResult
}

// RecordedEntry identifies one server entry that afw install wrapped.
type RecordedEntry struct {
	Path      []string `json:"path"`
	Name      string   `json:"name"`
	AddedArgs bool     `json:"added_args,omitempty"`
}

// mcpObject locates one mcpServers object within the document.
type mcpObject struct {
	path  []string
	start int
	end   int
}

// parsedEntry holds the relevant members of one server entry object.
type parsedEntry struct {
	cmd  *jsonMember
	args *jsonMember
	url  *jsonMember
	typ  *jsonMember
}

// Wrap rewrites stdio server entries in data to run behind afwPath, editing the
// original bytes in place without re-encoding the rest of the file. When
// includeProjects is true (for ~/.claude.json), every projects.<path>.mcpServers
// object is edited in addition to top-level mcpServers.
func Wrap(data []byte, afwPath string, includeProjects bool) (RewriteResult, error) {
	if afwPath == "" {
		return RewriteResult{}, errors.New("afw path must not be empty")
	}
	afwJSON, err := encodeJSONString(afwPath)
	if err != nil {
		return RewriteResult{}, err
	}
	objs, err := findMCPObjects(data, includeProjects)
	if err != nil {
		return RewriteResult{}, err
	}

	var entries []EntryResult
	var edits []byteEdit
	var wrapped []RecordedEntry

	for _, obj := range objs {
		members, err := parseJSONObject(data, obj.start, obj.end)
		if err != nil {
			return RewriteResult{}, err
		}
		seen := make(map[string]bool, len(members))
		for _, m := range members {
			if seen[m.Key] {
				return RewriteResult{}, errors.New("duplicate server name in mcpServers")
			}
			seen[m.Key] = true

			res, entryEdits, err := wrapEntry(data, obj.path, m, afwJSON)
			if err != nil {
				return RewriteResult{}, err
			}
			entries = append(entries, res)
			if res.Status == StatusWrapped {
				edits = append(edits, entryEdits...)
				wrapped = append(wrapped, RecordedEntry{
					Path:      clonePath(obj.path),
					Name:      m.Key,
					AddedArgs: res.AddedArgs,
				})
			}
		}
	}

	if len(edits) == 0 {
		return RewriteResult{Data: data, Changed: false, Entries: entries}, nil
	}
	out, err := applyByteEdits(data, edits)
	if err != nil {
		return RewriteResult{}, err
	}
	if err := checkWrapResult(data, out, includeProjects, wrapped); err != nil {
		return RewriteResult{}, err
	}
	return RewriteResult{Data: out, Changed: true, Entries: entries}, nil
}

// findMCPObjects validates the JSON document and locates top-level mcpServers
// and (when includeProjects is true) every projects.<path>.mcpServers object.
// Duplicate keys on the path to any of those objects refuse the whole file.
func findMCPObjects(data []byte, includeProjects bool) ([]mcpObject, error) {
	if !json.Valid(data) {
		return nil, errors.New("invalid JSON")
	}
	start := skipJSONWS(data, 0)
	if start >= len(data) || data[start] != '{' {
		return nil, errors.New("top-level JSON value must be an object")
	}
	end, err := scanJSONValueEnd(data, start)
	if err != nil {
		return nil, err
	}
	top, err := parseJSONObject(data, start, end)
	if err != nil {
		return nil, err
	}

	var mcpMember, projMember *jsonMember
	for i := range top {
		m := &top[i]
		switch m.Key {
		case "mcpServers":
			if mcpMember != nil {
				return nil, errors.New("duplicate top-level mcpServers key")
			}
			mcpMember = m
		case "projects":
			if !includeProjects {
				continue
			}
			if projMember != nil {
				return nil, errors.New("duplicate top-level projects key")
			}
			projMember = m
		}
	}

	var objs []mcpObject
	if mcpMember != nil {
		if data[mcpMember.ValStart] != '{' {
			return nil, errors.New("mcpServers must be an object")
		}
		objs = append(objs, mcpObject{
			path:  []string{"mcpServers"},
			start: mcpMember.ValStart,
			end:   mcpMember.ValEnd,
		})
	}
	if projMember != nil {
		projObjs, err := findProjectMCPObjects(data, projMember.ValStart, projMember.ValEnd)
		if err != nil {
			return nil, err
		}
		objs = append(objs, projObjs...)
	}
	return objs, nil
}

func findProjectMCPObjects(data []byte, start, end int) ([]mcpObject, error) {
	if data[start] != '{' {
		return nil, errors.New("projects must be an object")
	}
	projs, err := parseJSONObject(data, start, end)
	if err != nil {
		return nil, err
	}
	seenProj := make(map[string]bool, len(projs))
	var objs []mcpObject
	for _, p := range projs {
		if seenProj[p.Key] {
			return nil, errors.New("duplicate project key in projects")
		}
		seenProj[p.Key] = true
		if data[p.ValStart] != '{' {
			return nil, errors.New("project entry must be an object")
		}
		pm, err := parseJSONObject(data, p.ValStart, p.ValEnd)
		if err != nil {
			return nil, err
		}
		var projMCP *jsonMember
		for i := range pm {
			if pm[i].Key == "mcpServers" {
				if projMCP != nil {
					return nil, errors.New("duplicate mcpServers key in project")
				}
				projMCP = &pm[i]
			}
		}
		if projMCP != nil {
			if data[projMCP.ValStart] != '{' {
				return nil, errors.New("project mcpServers must be an object")
			}
			objs = append(objs, mcpObject{
				path:  []string{"projects", p.Key, "mcpServers"},
				start: projMCP.ValStart,
				end:   projMCP.ValEnd,
			})
		}
	}
	return objs, nil
}

// parseServerEntry parses a server entry object and rejects duplicate command,
// args, url or type keys so ambiguous entries refuse the whole file.
func parseServerEntry(data []byte, start, end int) (parsedEntry, error) {
	members, err := parseJSONObject(data, start, end)
	if err != nil {
		return parsedEntry{}, err
	}
	var pe parsedEntry
	for i := range members {
		m := &members[i]
		switch m.Key {
		case "command":
			if pe.cmd != nil {
				return parsedEntry{}, errors.New("duplicate command key in server entry")
			}
			pe.cmd = m
		case "args":
			if pe.args != nil {
				return parsedEntry{}, errors.New("duplicate args key in server entry")
			}
			pe.args = m
		case "url":
			if pe.url != nil {
				return parsedEntry{}, errors.New("duplicate url key in server entry")
			}
			pe.url = m
		case "type":
			if pe.typ != nil {
				return parsedEntry{}, errors.New("duplicate type key in server entry")
			}
			pe.typ = m
		}
	}
	return pe, nil
}

func wrapEntry(data []byte, objPath []string, m jsonMember, afwJSON []byte) (EntryResult, []byteEdit, error) {
	base := EntryResult{Path: clonePath(objPath), Name: m.Key}
	if data[m.ValStart] != '{' {
		base.Status = StatusProblem
		base.Message = "server entry must be an object"
		return base, nil, nil
	}
	pe, err := parseServerEntry(data, m.ValStart, m.ValEnd)
	if err != nil {
		return EntryResult{}, nil, err
	}

	var typVal string
	if pe.typ != nil {
		if data[pe.typ.ValStart] != '"' {
			base.Status = StatusProblem
			base.Message = "type must be a string"
			return base, nil, nil
		}
		typVal, _, err = scanJSONString(data, pe.typ.ValStart)
		if err != nil || typVal == "" {
			base.Status = StatusProblem
			base.Message = "type must be a non-empty string"
			return base, nil, nil
		}
	}
	var urlVal string
	if pe.url != nil {
		if data[pe.url.ValStart] != '"' {
			base.Status = StatusProblem
			base.Message = "url must be a string"
			return base, nil, nil
		}
		urlVal, _, err = scanJSONString(data, pe.url.ValStart)
		if err != nil || urlVal == "" {
			base.Status = StatusProblem
			base.Message = "url must be a non-empty string"
			return base, nil, nil
		}
	}
	if m.Key == "" {
		base.Status = StatusProblem
		base.Message = "server name must not be empty"
		return base, nil, nil
	}
	if pe.url != nil || (pe.typ != nil && typVal != "stdio") {
		base.Status = StatusRemote
		return base, nil, nil
	}

	if pe.cmd == nil || data[pe.cmd.ValStart] != '"' {
		base.Status = StatusProblem
		base.Message = "command must be a non-empty string"
		return base, nil, nil
	}
	cmdVal, _, err := scanJSONString(data, pe.cmd.ValStart)
	if err != nil || cmdVal == "" {
		base.Status = StatusProblem
		base.Message = "command must be a non-empty string"
		return base, nil, nil
	}

	var arr jsonArray
	var argVals []string
	if pe.args != nil {
		arr, argVals, err = parseStringArray(data, pe.args.ValStart, pe.args.ValEnd)
		if err != nil {
			base.Status = StatusProblem
			base.Message = "args must be an array of strings"
			return base, nil, nil
		}
	}

	if idx, ok := proxyCommandIndex(cmdVal, argVals); ok {
		base.Status = StatusAlready
		if raw, err := encodeJSONString(cmdVal); err == nil && !bytes.Equal(raw, afwJSON) {
			base.Message = "with another afw path"
		}
		base.Command = argVals[idx]
		base.Args = argVals[idx+1:]
		return base, nil, nil
	}

	nameRaw := data[m.KeyStart:m.KeyEnd]
	cmdRaw := data[pe.cmd.ValStart:pe.cmd.ValEnd]
	base.Status = StatusWrapped
	base.Command = cmdVal
	base.Args = argVals

	if pe.args == nil {
		base.AddedArgs = true
		var rep bytes.Buffer
		rep.Write(afwJSON)
		rep.WriteString(`, "args": ["proxy", "--name", `)
		rep.Write(nameRaw)
		rep.WriteString(`, "--", `)
		rep.Write(cmdRaw)
		rep.WriteByte(']')
		return base, []byteEdit{{Start: pe.cmd.ValStart, End: pe.cmd.ValEnd, Replace: rep.Bytes()}}, nil
	}

	var prefix bytes.Buffer
	prefix.WriteString(`"proxy", "--name", `)
	prefix.Write(nameRaw)
	prefix.WriteString(`, "--", `)
	prefix.Write(cmdRaw)
	if len(arr.Elems) > 0 {
		prefix.WriteString(", ")
	}
	edits := []byteEdit{
		{Start: pe.cmd.ValStart, End: pe.cmd.ValEnd, Replace: afwJSON},
		{Start: arr.Open + 1, End: arr.Open + 1, Replace: prefix.Bytes()},
	}
	return base, edits, nil
}

func parseStringArray(data []byte, start, end int) (jsonArray, []string, error) {
	if data[start] != '[' {
		return jsonArray{}, nil, errors.New("expected array")
	}
	arr, err := parseJSONArray(data, start, end)
	if err != nil {
		return jsonArray{}, nil, err
	}
	vals := make([]string, len(arr.Elems))
	for i, sp := range arr.Elems {
		if data[sp.Start] != '"' {
			return jsonArray{}, nil, errors.New("array element is not a string")
		}
		s, _, err := scanJSONString(data, sp.Start)
		if err != nil {
			return jsonArray{}, nil, err
		}
		vals[i] = s
	}
	return arr, vals, nil
}
