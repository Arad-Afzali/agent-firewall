package clientcfg

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testAfwPath = "/usr/local/bin/afw"

func TestWrapGoldenAndRoundTrip(t *testing.T) {
	tests := []struct {
		name            string
		inFile          string
		goldenFile      string
		includeProjects bool
		wantWrapped     int
		wantAlready     int
		wantRemote      int
	}{
		{"claude code", "claude.json", "claude.wrapped.json", true, 3, 1, 1},
		{"claude desktop", "desktop.json", "desktop.wrapped.json", false, 1, 0, 1},
		{"cursor user", "cursor-user.json", "cursor-user.wrapped.json", false, 1, 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			orig, err := os.ReadFile(filepath.Join("testdata", tc.inFile))
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join("testdata", tc.goldenFile))
			if err != nil {
				t.Fatal(err)
			}

			res, err := Wrap(orig, testAfwPath, tc.includeProjects)
			if err != nil {
				t.Fatalf("Wrap: %v", err)
			}
			if !res.Changed {
				t.Fatal("expected Changed=true")
			}
			if !bytes.Equal(res.Data, want) {
				t.Fatalf("wrapped mismatch:\ngot:\n%s\nwant:\n%s", res.Data, want)
			}

			var wrapped, already, remote int
			for _, e := range res.Entries {
				switch e.Status {
				case StatusWrapped:
					wrapped++
				case StatusAlready:
					already++
				case StatusRemote:
					remote++
				}
			}
			if wrapped != tc.wantWrapped || already != tc.wantAlready || remote != tc.wantRemote {
				t.Fatalf("counts wrapped=%d already=%d remote=%d, want %d/%d/%d",
					wrapped, already, remote, tc.wantWrapped, tc.wantAlready, tc.wantRemote)
			}

			// Wrapping a second time makes no changes.
			res2, err := Wrap(res.Data, testAfwPath, tc.includeProjects)
			if err != nil {
				t.Fatalf("second Wrap: %v", err)
			}
			if res2.Changed || !bytes.Equal(res2.Data, res.Data) {
				t.Fatal("second Wrap unexpectedly changed bytes")
			}

			// Unwrapping recorded entries restores original bytes byte for byte
			// and leaves pre-existing hand-wrapped entries untouched.
			rec := wrappedRecordedEntries(res.Entries)
			un, err := Unwrap(res.Data, tc.includeProjects, rec, false)
			if err != nil {
				t.Fatalf("Unwrap: %v", err)
			}
			if !un.Changed || !bytes.Equal(un.Data, orig) {
				t.Fatalf("unwrap mismatch:\ngot:\n%s\nwant:\n%s", un.Data, orig)
			}
			if tc.wantAlready > 0 {
				var still int
				for _, e := range un.Entries {
					if e.Status == StatusStillWrapped {
						still++
					}
				}
				if still != tc.wantAlready {
					t.Errorf("still-wrapped = %d, want %d", still, tc.wantAlready)
				}
			}
		})
	}
}

func TestWrapFormatsAndEdgeCases(t *testing.T) {
	tests := []struct {
		name            string
		in              string
		afwPath         string
		includeProjects bool
		wantSubstr      []string
		notSubstr       []string
	}{
		{
			name:       "args missing",
			in:         `{"mcpServers":{"a":{"command":"npx"}}}`,
			afwPath:    testAfwPath,
			wantSubstr: []string{`"command":"/usr/local/bin/afw", "args": ["proxy", "--name", "a", "--", "npx"]`},
		},
		{
			name:       "args empty []",
			in:         `{"mcpServers":{"a":{"command":"npx","args":[]}}}`,
			afwPath:    testAfwPath,
			wantSubstr: []string{`"args":["proxy", "--name", "a", "--", "npx"]`},
		},
		{
			name:       "args empty with space [ ]",
			in:         `{"mcpServers":{"a":{"command":"npx","args":[ ]}}}`,
			afwPath:    testAfwPath,
			wantSubstr: []string{`"args":["proxy", "--name", "a", "--", "npx" ]`},
		},
		{
			name:    "multi-line args",
			in:      "{\n  \"mcpServers\": {\n    \"a\": {\n      \"command\": \"npx\",\n      \"args\": [\n        \"-y\",\n        \"pkg\"\n      ]\n    }\n  }\n}\n",
			afwPath: testAfwPath,
			wantSubstr: []string{
				"\"args\": [\"proxy\", \"--name\", \"a\", \"--\", \"npx\", \n        \"-y\",",
			},
		},
		{
			name:       "tabs and CRLF and no final newline",
			in:         "{\r\n\t\"mcpServers\": {\r\n\t\t\"a\": {\"command\": \"npx\", \"args\": [\"-y\"]}\r\n\t}\r\n}",
			afwPath:    testAfwPath,
			wantSubstr: []string{"\r\n\t\"mcpServers\":"},
		},
		{
			name:       "args before command",
			in:         `{"mcpServers":{"a":{"args":["-y","pkg"],"command":"npx","env":{"K":"V"}}}}`,
			afwPath:    testAfwPath,
			wantSubstr: []string{`"args":["proxy", "--name", "a", "--", "npx", "-y","pkg"],"command":"/usr/local/bin/afw"`},
		},
		{
			name:       "escaped quotes unicode and u-escapes kept raw",
			in:         `{"mcpServers":{"a\"b\u0063é":{"command":"\/bin\/\u006epx","args":["x\"y","\u007a"]}}}`,
			afwPath:    testAfwPath,
			wantSubstr: []string{`"proxy", "--name", "a\"b\u0063é", "--", "\/bin\/\u006epx", "x\"y","\u007a"`},
		},
		{
			name:       "html chars in afw path not escaped",
			in:         `{"mcpServers":{"a":{"command":"npx"}}}`,
			afwPath:    `/opt/a<b>&c/afw`,
			wantSubstr: []string{`"/opt/a<b>&c/afw"`},
			notSubstr:  []string{`\u003c`, `\u003e`, `\u0026`},
		},
		{
			name:       "large numbers and 1.00 unchanged",
			in:         `{"big":90071992547409931234567890,"ratio":1.00,"mcpServers":{"a":{"command":"npx","timeout":1.00,"unknown":[1,2,3],"env":{"A":"1"}}}}`,
			afwPath:    testAfwPath,
			wantSubstr: []string{`"big":90071992547409931234567890`, `"ratio":1.00`, `"timeout":1.00`, `"unknown":[1,2,3]`, `"env":{"A":"1"}`},
		},
		{
			name:       "nested command in env untouched",
			in:         `{"mcpServers":{"a":{"command":"npx","env":{"command":"keep-me","args":"keep"}}}}`,
			afwPath:    testAfwPath,
			wantSubstr: []string{`"env":{"command":"keep-me","args":"keep"}`},
		},
		{
			name:            "deeper mcpServers untouched",
			in:              `{"settings":{"mcpServers":{"deep":{"command":"keep"}}},"mcpServers":{"a":{"command":"npx"}},"projects":{"/p":{"nested":{"mcpServers":{"deep2":{"command":"keep2"}}},"mcpServers":{"p1":{"command":"node"}}}}}`,
			afwPath:         testAfwPath,
			includeProjects: true,
			wantSubstr: []string{
				`"settings":{"mcpServers":{"deep":{"command":"keep"}}}`,
				`"nested":{"mcpServers":{"deep2":{"command":"keep2"}}}`,
				`"p1":{"command":"/usr/local/bin/afw"`,
			},
		},
		{
			name:       "type stdio wrapped",
			in:         `{"mcpServers":{"a":{"type":"stdio","command":"npx"}}}`,
			afwPath:    testAfwPath,
			wantSubstr: []string{`"type":"stdio","command":"/usr/local/bin/afw"`},
		},
		{
			name:       "server named --",
			in:         `{"mcpServers":{"--":{"command":"npx","args":["-y"]}}}`,
			afwPath:    testAfwPath,
			wantSubstr: []string{`"proxy", "--name", "--", "--", "npx", "-y"`},
		},
		{
			name:       "duplicate keys in unrelated object allowed",
			in:         `{"other":{"x":1,"x":2},"mcpServers":{"a":{"command":"npx","env":{"k":"1","k":"2"}}}}`,
			afwPath:    testAfwPath,
			wantSubstr: []string{`"other":{"x":1,"x":2}`},
		},
		{
			name:            "all projects in claude.json wrapped",
			in:              `{"projects":{"/p1":{"mcpServers":{"s1":{"command":"c1"}}},"/p2":{"allowedTools":[]},"/p3":{"mcpServers":{"s3":{"command":"c3","args":["x"]}}}}}`,
			afwPath:         testAfwPath,
			includeProjects: true,
			wantSubstr: []string{
				`"s1":{"command":"/usr/local/bin/afw", "args": ["proxy", "--name", "s1", "--", "c1"]}`,
				`"/p2":{"allowedTools":[]}`,
				`"s3":{"command":"/usr/local/bin/afw","args":["proxy", "--name", "s3", "--", "c3", "x"]}`,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			orig := []byte(tc.in)
			res, err := Wrap(orig, tc.afwPath, tc.includeProjects)
			if err != nil {
				t.Fatalf("Wrap: %v", err)
			}
			if !res.Changed {
				t.Fatal("expected Changed=true")
			}
			out := string(res.Data)
			for _, sub := range tc.wantSubstr {
				if !strings.Contains(out, sub) {
					t.Errorf("output missing %q:\n%s", sub, out)
				}
			}
			for _, sub := range tc.notSubstr {
				if strings.Contains(out, sub) {
					t.Errorf("output must not contain %q:\n%s", sub, out)
				}
			}

			rec := wrappedRecordedEntries(res.Entries)
			un, err := Unwrap(res.Data, tc.includeProjects, rec, false)
			if err != nil {
				t.Fatalf("Unwrap: %v", err)
			}
			if !bytes.Equal(un.Data, orig) {
				t.Fatalf("round-trip mismatch:\ngot:  %q\nwant: %q", un.Data, orig)
			}
		})
	}
}

func TestWrapRefusals(t *testing.T) {
	tests := []struct {
		name            string
		in              string
		includeProjects bool
	}{
		{"invalid JSON", `{"mcpServers": {`, false},
		{"line comment", "{\n// comment\n\"mcpServers\":{\"a\":{\"command\":\"npx\"}}}\n", false},
		{"block comment", `{"mcpServers":/* c */{"a":{"command":"npx"}}}`, false},
		{"trailing comma", `{"mcpServers":{"a":{"command":"npx",}}}`, false},
		{"utf8 BOM", "\xef\xbb\xbf" + `{"mcpServers":{"a":{"command":"npx"}}}`, false},
		{"top-level array", `[]`, false},
		{"top-level null", `null`, false},
		{"mcpServers not object", `{"mcpServers":[]}`, false},
		{"projects not object", `{"projects":[]}`, true},
		{"project entry not object", `{"projects":{"/a":null}}`, true},
		{"project mcpServers not object", `{"projects":{"/a":{"mcpServers":123}}}`, true},
		{"duplicate top mcpServers", `{"mcpServers":{},"mcpServers":{}}`, false},
		{"duplicate top mcpServers unicode", `{"mcpServers":{},"\u006dcpServers":{}}`, false},
		{"duplicate projects", `{"projects":{},"projects":{}}`, true},
		{"duplicate project path", `{"projects":{"/a":{},"\/a":{}}}`, true},
		{"duplicate project mcpServers", `{"projects":{"/a":{"mcpServers":{},"mcpServers":{}}}}`, true},
		{"duplicate server name", `{"mcpServers":{"a":{"command":"x"},"\u0061":{"command":"y"}}}`, false},
		{"duplicate remote name", `{"mcpServers":{"a":{"url":"https://a"},"a":{"url":"https://b"}}}`, false},
		{"duplicate command", `{"mcpServers":{"a":{"command":"x","command":"y"}}}`, false},
		{"duplicate args unicode", `{"mcpServers":{"a":{"command":"x","args":[],"\u0061rgs":[]}}}`, false},
		{"duplicate url", `{"mcpServers":{"a":{"url":"https://a","url":"https://b"}}}`, false},
		{"duplicate type", `{"mcpServers":{"a":{"type":"http","type":"sse"}}}`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Wrap([]byte(tc.in), testAfwPath, tc.includeProjects); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if _, err := Unwrap([]byte(tc.in), tc.includeProjects, nil, true); err == nil {
				t.Fatalf("expected Unwrap error for %s, got nil", tc.name)
			}
		})
	}
}

func TestWrapCaseSensitivityAndNoOp(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		{"MCPServers wrong case", `{"MCPServers":{"a":{"command":"npx"}}}`},
		{"Projects wrong case", `{"Projects":{"/x":{"mcpServers":{"a":{"command":"npx"}}}}}`},
		{"already wrapped exe", `{"mcpServers":{"a":{"command":"C:/bin/afw.exe","args":["proxy","--name","a","--","npx"]}}}`},
		{"remote url", `{"mcpServers":{"a":{"url":"https://mcp.example.com"}}}`},
		{"remote http type", `{"mcpServers":{"a":{"type":"http","url":"https://mcp.example.com"}}}`},
		{"remote sse type", `{"mcpServers":{"a":{"type":"sse"}}}`},
		{"remote streamable-http", `{"mcpServers":{"a":{"type":"streamable-http","url":"https://mcp.example.com"}}}`},
		{"remote url with command", `{"mcpServers":{"a":{"command":"npx","url":"https://mcp.example.com"}}}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Wrap([]byte(tc.in), testAfwPath, true)
			if err != nil {
				t.Fatalf("Wrap: %v", err)
			}
			if res.Changed || string(res.Data) != tc.in {
				t.Fatalf("unexpected change: %s", res.Data)
			}
		})
	}
}

func TestWrapBadEntriesBesideGood(t *testing.T) {
	in := `{
  "mcpServers": {
    "good": {"command": "npx", "args": ["-y"]},
    "nullEntry": null,
    "numCmd": {"command": 123},
    "emptyCmd": {"command": ""},
    "badArgs": {"command": "npx", "args": "not-array"},
    "badArgElem": {"command": "npx", "args": ["ok", 42]},
    "nullArgs": {"command": "npx", "args": null},
    "badType": {"command": "npx", "type": 7},
    "badURL": {"url": 99},
    "": {"command": "npx"},
    "wrongCaseCmd": {"Command": "npx"},
    "remote": {"url": "https://example.com/mcp"}
  }
}`
	res, err := Wrap([]byte(in), testAfwPath, false)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if !res.Changed {
		t.Fatal("expected good entry to be wrapped")
	}
	byName := map[string]EntryResult{}
	for _, e := range res.Entries {
		byName[e.Name] = e
	}
	if byName["good"].Status != StatusWrapped {
		t.Errorf("good status = %v", byName["good"].Status)
	}
	if byName["remote"].Status != StatusRemote {
		t.Errorf("remote status = %v", byName["remote"].Status)
	}
	for _, bad := range []string{"nullEntry", "numCmd", "emptyCmd", "badArgs", "badArgElem", "nullArgs", "badType", "badURL", "", "wrongCaseCmd"} {
		if byName[bad].Status != StatusProblem {
			t.Errorf("%q status = %v, want problem", bad, byName[bad].Status)
		}
	}
	if !json.Valid(res.Data) {
		t.Fatal("output is not valid JSON")
	}
}

func TestUnwrapReformattedAndExtraFlags(t *testing.T) {
	tests := []struct {
		name      string
		in        string
		recorded  []RecordedEntry
		unwrapAll bool
		wantCmd   string
		wantArgs  []string
		wantHasAr bool // whether "args" key remains in JSON
	}{
		{
			name: "reformatted multiline with added --mode monitor",
			in: `{
  "mcpServers": {
    "s": {
      "command": "/usr/local/bin/afw",
      "args": [
        "proxy",
        "--mode",
        "monitor",
        "--name",
        "s",
        "--",
        "npx",
        "-y",
        "@example/srv"
      ],
      "env": {"A": "1"}
    }
  }
}`,
			recorded:  []RecordedEntry{{Path: []string{"mcpServers"}, Name: "s", AddedArgs: false}},
			wantCmd:   "npx",
			wantArgs:  []string{"-y", "@example/srv"},
			wantHasAr: true,
		},
		{
			name: "reformatted multiline with added_args removed",
			in: `{
  "mcpServers": {
    "s": {
      "command": "/usr/local/bin/afw",
      "args": [
        "proxy",
        "--mode",
        "monitor",
        "--name",
        "s",
        "--",
        "npx"
      ],
      "env": {"A": "1"}
    }
  }
}`,
			recorded:  []RecordedEntry{{Path: []string{"mcpServers"}, Name: "s", AddedArgs: true}},
			wantCmd:   "npx",
			wantArgs:  nil,
			wantHasAr: false,
		},
		{
			name:      "added_args but another key inserted between command and args leaves empty array",
			in:        `{"mcpServers":{"s":{"command":"/usr/local/bin/afw","env":{},"args":["proxy","--name","s","--","npx"]}}}`,
			recorded:  []RecordedEntry{{Path: []string{"mcpServers"}, Name: "s", AddedArgs: true}},
			wantCmd:   "npx",
			wantArgs:  []string{},
			wantHasAr: true,
		},
		{
			name:      "added_args but args moved before command leaves empty array",
			in:        `{"mcpServers":{"s":{"args":["proxy","--name","s","--","npx"],"command":"/usr/local/bin/afw"}}}`,
			recorded:  []RecordedEntry{{Path: []string{"mcpServers"}, Name: "s", AddedArgs: true}},
			wantCmd:   "npx",
			wantArgs:  []string{},
			wantHasAr: true,
		},
		{
			name:      "minified reformatted without spaces after commas",
			in:        `{"mcpServers":{"s":{"command":"/usr/local/bin/afw","args":["proxy","--name","s","--","npx","-y"]}}}`,
			recorded:  []RecordedEntry{{Path: []string{"mcpServers"}, Name: "s", AddedArgs: false}},
			wantCmd:   "npx",
			wantArgs:  []string{"-y"},
			wantHasAr: true,
		},
		{
			name:      "unwrapAll unwraps unrecorded entry leaving empty args",
			in:        `{"mcpServers":{"s":{"command":"/usr/local/bin/afw","args":["proxy","--name","s","--","npx"]}}}`,
			recorded:  nil,
			unwrapAll: true,
			wantCmd:   "npx",
			wantArgs:  []string{},
			wantHasAr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Unwrap([]byte(tc.in), false, tc.recorded, tc.unwrapAll)
			if err != nil {
				t.Fatalf("Unwrap: %v", err)
			}
			if !res.Changed {
				t.Fatal("expected Changed=true")
			}
			var doc struct {
				MCPServers map[string]map[string]json.RawMessage `json:"mcpServers"`
			}
			if err := json.Unmarshal(res.Data, &doc); err != nil {
				t.Fatalf("invalid output JSON: %v\n%s", err, res.Data)
			}
			s := doc.MCPServers["s"]
			var gotCmd string
			if err := json.Unmarshal(s["command"], &gotCmd); err != nil || gotCmd != tc.wantCmd {
				t.Fatalf("command = %q (err %v), want %q", gotCmd, err, tc.wantCmd)
			}
			rawArgs, hasArgs := s["args"]
			if hasArgs != tc.wantHasAr {
				t.Fatalf("hasArgs = %v, want %v (out=%s)", hasArgs, tc.wantHasAr, res.Data)
			}
			if hasArgs {
				var gotArgs []string
				if err := json.Unmarshal(rawArgs, &gotArgs); err != nil {
					t.Fatalf("unmarshal args: %v", err)
				}
				if strings.Join(gotArgs, "|") != strings.Join(tc.wantArgs, "|") || len(gotArgs) != len(tc.wantArgs) {
					t.Fatalf("args = %#v, want %#v", gotArgs, tc.wantArgs)
				}
			}
		})
	}
}

func TestProxyCommandIndex(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want int
		ok   bool
	}{
		{"plain", []string{"proxy", "--name", "a", "--", "npx"}, 4, true},
		{"joined flag", []string{"proxy", "--name=a", "--", "npx"}, 3, true},
		{"flag value is --", []string{"proxy", "--name", "--", "--", "npx"}, 4, true},
		// Flags end at the first other word: afw proxy starts evil, not good.
		{"command before --", []string{"proxy", "--name", "a", "evil", "--", "good"}, 0, false},
		{"no command", []string{"proxy", "--name", "a", "--"}, 0, false},
		{"other subcommand", []string{"scan", "--", "npx"}, 0, false},
	}
	for _, tt := range tests {
		if got, ok := proxyCommandIndex("/x/afw", tt.args); got != tt.want || ok != tt.ok {
			t.Errorf("%s: got %d, %v", tt.name, got, ok)
		}
	}
}

func TestWrapReportsOtherAfwPath(t *testing.T) {
	in := `{"mcpServers":{"a":{"command":"/old/afw","args":["proxy","--name","a","--","npx"]},` +
		`"b":{"command":"/usr/local/bin/afw","args":["proxy","--name","b","--","npx"]}}}`
	res, err := Wrap([]byte(in), testAfwPath, false)
	if err != nil || res.Changed {
		t.Fatalf("err=%v changed=%v", err, res.Changed)
	}
	if res.Entries[0].Message == "" || res.Entries[1].Message != "" {
		t.Errorf("entries = %+v", res.Entries)
	}
}

// The self-check must notice an entry that would start something else.
func TestCheckSameData(t *testing.T) {
	plain := `{"n":1,"mcpServers":{"a":{"command":"npx","args":["x"]}}}`
	ch := []RecordedEntry{{Path: []string{"mcpServers"}, Name: "a"}}
	wrapped := func(n, args string) []byte {
		return []byte(`{"n":` + n + `,"mcpServers":{"a":{"command":"/x/afw","args":["proxy","--name","a","--",` + args + `]}}}`)
	}
	if err := checkSameData(wrapped("1", `"npx","x"`), []byte(plain), ch); err != nil {
		t.Errorf("same data: %v", err)
	}
	for _, bad := range [][]byte{wrapped("1", `"npx","y"`), wrapped("1", `"npm","x"`), wrapped("1", `"npx"`), wrapped("2", `"npx","x"`), []byte(plain)} {
		if checkSameData(bad, []byte(plain), ch) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
