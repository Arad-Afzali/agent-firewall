package clientcfg

import (
	"errors"
)

// Unwrap reverses Wrap in place. Only entries listed in recorded are unwrapped
// unless unwrapAll is true. Entries that are gone or no longer wrapped are
// skipped silently; remaining wrapped entries that were not selected are
// reported with StatusStillWrapped.
func Unwrap(data []byte, includeProjects bool, recorded []RecordedEntry, unwrapAll bool) (RewriteResult, error) {
	res, unwrapped, err := unwrapCore(data, includeProjects, recorded, unwrapAll)
	if err != nil {
		return RewriteResult{}, err
	}
	if !res.Changed {
		return res, nil
	}
	if err := checkUnwrapResult(data, res.Data, unwrapped); err != nil {
		return RewriteResult{}, err
	}
	return res, nil
}

func unwrapCore(data []byte, includeProjects bool, recorded []RecordedEntry, unwrapAll bool) (RewriteResult, []RecordedEntry, error) {
	objs, err := findMCPObjects(data, includeProjects)
	if err != nil {
		return RewriteResult{}, nil, err
	}
	recMap := make(map[string]RecordedEntry, len(recorded))
	for _, r := range recorded {
		recMap[entryMapKey(r.Path, r.Name)] = r
	}

	var entries []EntryResult
	var edits []byteEdit
	var unwrapped []RecordedEntry

	for _, obj := range objs {
		members, err := parseJSONObject(data, obj.start, obj.end)
		if err != nil {
			return RewriteResult{}, nil, err
		}
		seen := make(map[string]bool, len(members))
		for _, m := range members {
			if seen[m.Key] {
				return RewriteResult{}, nil, errors.New("duplicate server name in mcpServers")
			}
			seen[m.Key] = true

			rec, isRec := recMap[entryMapKey(obj.path, m.Key)]
			res, entryEdits, keep, err := unwrapEntry(data, obj.path, m, isRec, rec.AddedArgs, unwrapAll)
			if err != nil {
				return RewriteResult{}, nil, err
			}
			if !keep {
				continue
			}
			entries = append(entries, res)
			if res.Status == StatusUnwrapped {
				edits = append(edits, entryEdits...)
				unwrapped = append(unwrapped, RecordedEntry{
					Path: clonePath(obj.path),
					Name: m.Key,
				})
			}
		}
	}

	if len(edits) == 0 {
		return RewriteResult{Data: data, Changed: false, Entries: entries}, nil, nil
	}
	out, err := applyByteEdits(data, edits)
	if err != nil {
		return RewriteResult{}, nil, err
	}
	return RewriteResult{Data: out, Changed: true, Entries: entries}, unwrapped, nil
}

func unwrapEntry(data []byte, objPath []string, m jsonMember, isRec, addedArgs, unwrapAll bool) (EntryResult, []byteEdit, bool, error) {
	if data[m.ValStart] != '{' {
		return EntryResult{}, nil, false, nil
	}
	pe, err := parseServerEntry(data, m.ValStart, m.ValEnd)
	if err != nil {
		return EntryResult{}, nil, false, err
	}
	if pe.url != nil || pe.cmd == nil || pe.args == nil || data[pe.cmd.ValStart] != '"' {
		return EntryResult{}, nil, false, nil
	}
	if pe.typ != nil {
		if data[pe.typ.ValStart] != '"' {
			return EntryResult{}, nil, false, nil
		}
		typVal, _, err := scanJSONString(data, pe.typ.ValStart)
		if err != nil || typVal != "stdio" {
			return EntryResult{}, nil, false, nil
		}
	}
	cmdVal, _, err := scanJSONString(data, pe.cmd.ValStart)
	if err != nil {
		return EntryResult{}, nil, false, nil
	}
	arr, argVals, err := parseStringArray(data, pe.args.ValStart, pe.args.ValEnd)
	if err != nil {
		return EntryResult{}, nil, false, nil
	}
	idx, ok := proxyCommandIndex(cmdVal, argVals)
	if !ok {
		return EntryResult{}, nil, false, nil
	}

	res := EntryResult{
		Path:    clonePath(objPath),
		Name:    m.Key,
		Command: argVals[idx],
		Args:    argVals[idx+1:],
	}
	if !isRec && !unwrapAll {
		res.Status = StatusStillWrapped
		return res, nil, true, nil
	}

	res.Status = StatusUnwrapped
	innerSpan := arr.Elems[idx]
	innerRaw := data[innerSpan.Start:innerSpan.End]
	remaining := len(arr.Elems) - (idx + 1)

	if isRec && addedArgs && remaining == 0 && canRemoveAddedArgs(data, pe.cmd.ValEnd, pe.args.KeyStart) {
		edit := byteEdit{Start: pe.cmd.ValStart, End: pe.args.ValEnd, Replace: innerRaw}
		return res, []byteEdit{edit}, true, nil
	}

	cutEnd := innerSpan.End
	if remaining > 0 {
		p := skipJSONWS(data, innerSpan.End)
		if p >= len(data) || data[p] != ',' {
			return EntryResult{}, nil, false, errors.New("expected comma after wrapped command")
		}
		p++
		if p < len(data) && data[p] == ' ' {
			p++
		}
		cutEnd = p
	}
	edits := []byteEdit{
		{Start: pe.cmd.ValStart, End: pe.cmd.ValEnd, Replace: innerRaw},
		{Start: arr.Open + 1, End: cutEnd, Replace: nil},
	}
	return res, edits, true, nil
}

// canRemoveAddedArgs reports whether the text between the command value and
// the args key consists solely of JSON whitespace and one comma.
func canRemoveAddedArgs(data []byte, cmdValEnd, argsKeyStart int) bool {
	if cmdValEnd > argsKeyStart || argsKeyStart > len(data) {
		return false
	}
	commas := 0
	for i := cmdValEnd; i < argsKeyStart; i++ {
		if data[i] == ',' {
			commas++
		} else if !isJSONWS(data[i]) {
			return false
		}
	}
	return commas == 1
}
