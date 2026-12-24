package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writePolicyFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "afw.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func setupEnv(t *testing.T) (afwHome, userHome string) {
	t.Helper()
	afwHome = filepath.Join(t.TempDir(), "afw")
	userHome = filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(userHome, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AFW_HOME", afwHome)
	t.Setenv("HOME", userHome)
	return afwHome, userHome
}

func TestLoadArchitectureExample(t *testing.T) {
	_, userHome := setupEnv(t)

	docPath := filepath.Join("..", "..", "docs", "ARCHITECTURE.md")
	raw, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("read ARCHITECTURE.md: %v", err)
	}
	yamlBlock := extractSection10YAML(t, string(raw))

	path := writePolicyFile(t, yamlBlock)
	p, err := Load(path)
	if err != nil {
		t.Fatalf("Load(ARCHITECTURE §10) error = %v", err)
	}
	checkAccepted(t, p)

	wantServers := map[string]Server{
		"filesystem": {
			Roots:  []string{filepath.Join(userHome, "projects")},
			Labels: map[string][]string{"read_file": {LabelDataPrivate}},
		},
		"github": {
			Labels: map[string][]string{
				"search_issues": {LabelSourceUntrusted},
				"create_issue":  {LabelSinkEgress},
			},
		},
		"notes": {Resources: []string{LabelDataPrivate}, Prompts: []string{}},
	}
	if !reflect.DeepEqual(p.Servers, wantServers) {
		t.Fatalf("Servers = %#v, want %#v", p.Servers, wantServers)
	}

	p.Servers = map[string]Server{}
	if !reflect.DeepEqual(p, Default()) {
		t.Fatalf("loaded §10 policy without servers = %+v, want Default() = %+v", p, Default())
	}
}

func extractSection10YAML(t *testing.T, doc string) string {
	t.Helper()
	const heading = "## 10. Policy file"
	idx := strings.Index(doc, heading)
	if idx < 0 {
		t.Fatalf("%q not found in ARCHITECTURE.md", heading)
	}
	rest := doc[idx+len(heading):]
	const fenceStart = "```yaml\n"
	start := strings.Index(rest, fenceStart)
	if start < 0 {
		t.Fatal("yaml fence not found under section 10")
	}
	rest = rest[start+len(fenceStart):]
	end := strings.Index(rest, "\n```")
	if end < 0 {
		t.Fatal("closing fence not found under section 10")
	}
	return rest[:end] + "\n"
}

func TestLoadDefault(t *testing.T) {
	t.Run("absent returns defaults", func(t *testing.T) {
		setupEnv(t)
		p, err := LoadDefault()
		if err != nil {
			t.Fatalf("LoadDefault() error = %v", err)
		}
		if !reflect.DeepEqual(p, Default()) {
			t.Fatalf("got %+v, want Default()", p)
		}
	})

	t.Run("present loads file", func(t *testing.T) {
		setupEnv(t)
		path, err := DefaultPath()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("version: 1\nmode: monitor\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := LoadDefault()
		if err != nil {
			t.Fatalf("LoadDefault() error = %v", err)
		}
		if p.Mode != ModeMonitor {
			t.Fatalf("Mode = %q, want monitor", p.Mode)
		}
	})

	t.Run("valid symlink loads target", func(t *testing.T) {
		setupEnv(t)
		target := writePolicyFile(t, "version: 1\non_trifecta: deny\n")
		path, err := DefaultPath()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		p, err := LoadDefault()
		if err != nil {
			t.Fatalf("LoadDefault() error = %v", err)
		}
		if p.OnTrifecta != TrifectaDeny {
			t.Fatalf("OnTrifecta = %q, want deny", p.OnTrifecta)
		}
	})

	t.Run("dangling symlink is an error", func(t *testing.T) {
		setupEnv(t)
		path, err := DefaultPath()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(t.TempDir(), "missing.yaml"), path); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDefault(); err == nil {
			t.Fatal("LoadDefault() = nil on dangling symlink, want error")
		}
	})

	t.Run("directory is an error", func(t *testing.T) {
		setupEnv(t)
		path, err := DefaultPath()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDefault(); err == nil {
			t.Fatal("LoadDefault() = nil on directory, want error")
		}
	})

	t.Run("permission error is an error", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("running as root ignores file permissions")
		}
		setupEnv(t)
		path, err := DefaultPath()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("version: 1\n"), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
		if _, err := LoadDefault(); err == nil {
			t.Fatal("LoadDefault() = nil on unreadable file, want error")
		}
	})
}

func TestLoadFileChecks(t *testing.T) {
	setupEnv(t)

	missing := filepath.Join(t.TempDir(), "missing.yaml")
	if _, err := Load(missing); err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatalf("Load(missing) = %v, want error naming path", err)
	}

	dir := t.TempDir()
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), dir) {
		t.Fatalf("Load(dir) = %v, want error naming path", err)
	}

	// Exactly 1 MiB must succeed; 1 MiB + 1 byte must fail.
	prefix := "version: 1\n#"
	exact := prefix + strings.Repeat("a", maxPolicySize-len(prefix))
	if _, err := Load(writePolicyFile(t, exact)); err != nil {
		t.Fatalf("Load(1 MiB) error = %v", err)
	}
	overPath := writePolicyFile(t, exact+"a")
	if _, err := Load(overPath); err == nil || !strings.Contains(err.Error(), overPath) {
		t.Fatalf("Load(1 MiB + 1) = %v, want error naming path", err)
	}
}

func TestLoadValid(t *testing.T) {
	_, userHome := setupEnv(t)

	tests := []struct {
		name  string
		yaml  string
		check func(t *testing.T, p *Policy)
	}{
		{
			name: "empty file",
			yaml: "",
			check: func(t *testing.T, p *Policy) {
				if !reflect.DeepEqual(p, Default()) {
					t.Fatalf("got %+v, want Default()", p)
				}
			},
		},
		{
			name: "document marker only",
			yaml: "---\n",
			check: func(t *testing.T, p *Policy) {
				if !reflect.DeepEqual(p, Default()) {
					t.Fatalf("got %+v, want Default()", p)
				}
			},
		},
		{
			name: "comments and whitespace only",
			yaml: "# header\n\n  # indented comment\n",
			check: func(t *testing.T, p *Policy) {
				if !reflect.DeepEqual(p, Default()) {
					t.Fatalf("got %+v, want Default()", p)
				}
			},
		},
		{
			name: "empty mapping",
			yaml: "{}\n",
			check: func(t *testing.T, p *Policy) {
				if !reflect.DeepEqual(p, Default()) {
					t.Fatalf("got %+v, want Default()", p)
				}
			},
		},
		{
			name: "version only",
			yaml: "version: 1\n",
			check: func(t *testing.T, p *Policy) {
				if !reflect.DeepEqual(p, Default()) {
					t.Fatalf("got %+v, want Default()", p)
				}
			},
		},
		{
			name: "all non-default values",
			yaml: strings.Join([]string{
				"version: 1",
				"mode: monitor",
				"on_trifecta: allow",
				"on_injected_output: block",
				"detect:",
				"  hide_at: critical",
				"ml:",
				"  enabled: false",
				"  threshold: 1",
				"  on_sidecar_down: deny",
				"pins:",
				"  on_unpinned: hide",
				"flow:",
				"  unknown_is_egress: true",
				"egress_allow:",
				"  - API.GitHub.COM",
				"  - localhost",
				"  - 127.0.0.1",
				"  - 2001:DB8::1",
				"  - '::1'",
				"  - 1.example.com",
				"servers:",
				"  fs:",
				"    roots:",
				`      - "~"`,
				"      - ~/",
				"      - ~/work/../projects/",
				"      - /var/data/../lib/",
				"      - /",
				"    labels:",
				"      all_three: [source:untrusted, data:private, sink:egress]",
				"      none_explicit: []",
				"    resources: [data:private]",
				"    prompts: []",
				"  null_server: null",
				"  empty_server:",
				"  null_labels_server:",
				"    labels: null",
			}, "\n") + "\n",
			check: func(t *testing.T, p *Policy) {
				if p.Mode != ModeMonitor || p.OnTrifecta != TrifectaAllow || p.OnInjectedOutput != InjectedOutputBlock {
					t.Fatalf("top fields = %+v", p)
				}
				if p.Detect.HideAt != SeverityCritical {
					t.Fatalf("HideAt = %q", p.Detect.HideAt)
				}
				if p.ML.Enabled || p.ML.Threshold != 1 || p.ML.OnSidecarDown != SidecarDownDeny {
					t.Fatalf("ML = %+v", p.ML)
				}
				if p.Pins.OnUnpinned != UnpinnedHide || !p.Flow.UnknownIsEgress {
					t.Fatalf("Pins=%+v Flow=%+v", p.Pins, p.Flow)
				}
				wantHosts := []string{"api.github.com", "localhost", "127.0.0.1", "2001:db8::1", "::1", "1.example.com"}
				if !reflect.DeepEqual(p.EgressAllow, wantHosts) {
					t.Fatalf("EgressAllow = %#v, want %#v", p.EgressAllow, wantHosts)
				}
				wantRoots := []string{userHome, userHome, filepath.Join(userHome, "projects"), "/var/lib", "/"}
				if !reflect.DeepEqual(p.Servers["fs"].Roots, wantRoots) {
					t.Fatalf("fs roots = %#v, want %#v", p.Servers["fs"].Roots, wantRoots)
				}
				noneLabels, ok := p.Servers["fs"].Labels["none_explicit"]
				if !ok || noneLabels == nil || len(noneLabels) != 0 {
					t.Fatalf("none_explicit = %#v (ok=%v), want present non-nil empty slice", noneLabels, ok)
				}
				if _, ok := p.Servers["fs"].Labels["absent_tool"]; ok {
					t.Fatal("absent_tool unexpectedly present")
				}
				if !reflect.DeepEqual(p.Servers["fs"].Resources, []string{LabelDataPrivate}) {
					t.Fatalf("fs resources = %#v, want [data:private]", p.Servers["fs"].Resources)
				}
				if p.Servers["fs"].Prompts == nil || len(p.Servers["fs"].Prompts) != 0 {
					t.Fatalf("fs prompts = %#v, want non-nil empty slice", p.Servers["fs"].Prompts)
				}
				if srv, ok := p.Servers["null_server"]; !ok || srv.Roots != nil || srv.Labels != nil || srv.Resources != nil || srv.Prompts != nil {
					t.Fatalf("null_server = %#v (ok=%v), want empty Server", srv, ok)
				}
				if srv, ok := p.Servers["empty_server"]; !ok || srv.Roots != nil || srv.Labels != nil {
					t.Fatalf("empty_server = %#v (ok=%v), want empty Server", srv, ok)
				}
				if srv, ok := p.Servers["null_labels_server"]; !ok || srv.Labels != nil {
					t.Fatalf("null_labels_server = %#v (ok=%v)", srv, ok)
				}
			},
		},
		{
			name: "null scalar keys and sections keep defaults",
			yaml: strings.Join([]string{
				"version: 1",
				"mode: null",
				"on_trifecta: ~",
				"on_injected_output:",
				"detect:",
				"  hide_at: null",
				"ml:",
				"  enabled: null",
				"  threshold: ~",
				"  on_sidecar_down:",
				"pins:",
				"  on_unpinned: null",
				"flow:",
				"  unknown_is_egress: null",
				"egress_allow: null",
				"servers: null",
			}, "\n") + "\n",
			check: func(t *testing.T, p *Policy) {
				if !reflect.DeepEqual(p, Default()) {
					t.Fatalf("got %+v, want Default()", p)
				}
			},
		},
		{
			name: "null sections keep defaults",
			yaml: "version: 1\ndetect: null\nml: ~\npins:\nflow: null\n",
			check: func(t *testing.T, p *Policy) {
				if !reflect.DeepEqual(p, Default()) {
					t.Fatalf("got %+v, want Default()", p)
				}
			},
		},
		{
			name: "all severity levels",
			yaml: "version: 1\ndetect:\n  hide_at: info\n",
			check: func(t *testing.T, p *Policy) {
				if p.Detect.HideAt != SeverityInfo {
					t.Fatalf("HideAt = %q", p.Detect.HideAt)
				}
			},
		},
		{
			name: "yaml anchor and alias",
			yaml: "version: 1\nservers:\n  a:\n    labels:\n      t1: &priv [data:private]\n      t2: *priv\n",
			check: func(t *testing.T, p *Policy) {
				want := []string{LabelDataPrivate}
				if !reflect.DeepEqual(p.Servers["a"].Labels["t2"], want) {
					t.Fatalf("t2 labels = %#v, want %#v", p.Servers["a"].Labels["t2"], want)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := writePolicyFile(t, tc.yaml)
			p, err := Load(path)
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			checkAccepted(t, p)
			tc.check(t, p)
		})
	}
}

func TestLoadErrors(t *testing.T) {
	setupEnv(t)

	tests := []struct {
		name        string
		yaml        string
		wantParts   []string
		forbidParts []string
	}{
		{
			name:      "missing version in non-empty mapping",
			yaml:      "mode: monitor\n",
			wantParts: []string{"line 1", "version"},
		},
		{
			name:      "version 2",
			yaml:      "version: 2\n",
			wantParts: []string{"line 1", "version", "2"},
		},
		{
			name:      "version 0",
			yaml:      "version: 0\n",
			wantParts: []string{"line 1", "version", "0"},
		},
		{
			name:      "version null",
			yaml:      "version: null\nmode: enforce\n",
			wantParts: []string{"line 1", "version"},
		},
		{
			name:      "version string",
			yaml:      "version: \"1\"\n",
			wantParts: []string{"line 1", "version"},
		},
		{
			name:      "version float",
			yaml:      "version: 1.0\n",
			wantParts: []string{"line 1", "version"},
		},
		{
			name:      "non-mapping top level scalar",
			yaml:      "hello\n",
			wantParts: []string{"line 1", "mapping"},
		},
		{
			name:      "non-mapping top level sequence",
			yaml:      "- a\n- b\n",
			wantParts: []string{"line 1", "mapping"},
		},
		{
			name:      "non-mapping top level null",
			yaml:      "null\n",
			wantParts: []string{"line 1", "mapping"},
		},
		{
			name:      "second YAML document",
			yaml:      "version: 1\n---\nversion: 1\n",
			wantParts: []string{"line 3", "multiple YAML documents"},
		},
		{
			name:      "second empty YAML document",
			yaml:      "version: 1\n---\n",
			wantParts: []string{"multiple YAML documents"},
		},
		{
			name:        "unknown top-level key",
			yaml:        "version: 1\nmde: monitor\n",
			wantParts:   []string{"line 2", "mde"},
			forbidParts: []string{"policy.", "Policy", "struct"},
		},
		{
			name:        "unknown detect key",
			yaml:        "version: 1\ndetect:\n  hide_level: high\n",
			wantParts:   []string{"line 3", "detect.hide_level"},
			forbidParts: []string{"policy.", "Detect", "struct"},
		},
		{
			name:        "unknown ml key",
			yaml:        "version: 1\nml:\n  treshold: 0.9\n",
			wantParts:   []string{"line 3", "ml.treshold"},
			forbidParts: []string{"policy.", "ML", "struct"},
		},
		{
			name:        "unknown pins key",
			yaml:        "version: 1\npins:\n  auto: true\n",
			wantParts:   []string{"line 3", "pins.auto"},
			forbidParts: []string{"policy.", "Pins", "struct"},
		},
		{
			name:        "unknown flow key",
			yaml:        "version: 1\nflow:\n  strict: true\n",
			wantParts:   []string{"line 3", "flow.strict"},
			forbidParts: []string{"policy.", "Flow", "struct"},
		},
		{
			name:        "unknown server key",
			yaml:        "version: 1\nservers:\n  github:\n    root: [/tmp]\n",
			wantParts:   []string{"line 4", "servers.github.root"},
			forbidParts: []string{"policy.", "Server", "struct"},
		},
		{
			name:      "duplicate top-level key",
			yaml:      "version: 1\nmode: enforce\nmode: monitor\n",
			wantParts: []string{"line 3", "duplicate", "mode"},
		},
		{
			name:      "duplicate nested key",
			yaml:      "version: 1\nml:\n  threshold: 0.5\n  threshold: 0.8\n",
			wantParts: []string{"line 4", "duplicate", "ml.threshold"},
		},
		{
			name:      "duplicate server key",
			yaml:      "version: 1\nservers:\n  fs: {}\n  fs: {}\n",
			wantParts: []string{"line 4", "duplicate", "servers.fs"},
		},
		{
			name:      "duplicate tool label key",
			yaml:      "version: 1\nservers:\n  fs:\n    labels:\n      read: []\n      read: [data:private]\n",
			wantParts: []string{"line 6", "duplicate", "servers.fs.labels.read"},
		},
		{
			name:      "enum exact error format",
			yaml:      "version: 1\nmode: enforce\non_trifecta: alow\n",
			wantParts: []string{`: line 3: on_trifecta: "alow" is not one of ask, deny, allow`},
		},
		{
			name:      "enum wrong case",
			yaml:      "version: 1\nmode: Enforce\n",
			wantParts: []string{"line 2", "mode", `"Enforce"`, "enforce, monitor"},
		},
		{
			name:      "enum nested hide_at",
			yaml:      "version: 1\ndetect:\n  hide_at: severe\n",
			wantParts: []string{"line 3", "detect.hide_at", `"severe"`, "info, low, medium, high, critical"},
		},
		{
			name:      "enum non-scalar",
			yaml:      "version: 1\nmode: [enforce]\n",
			wantParts: []string{"line 2", "mode", "enforce, monitor"},
		},
		{
			name:      "enum boolean scalar",
			yaml:      "version: 1\npins:\n  on_unpinned: true\n",
			wantParts: []string{"line 3", "pins.on_unpinned", "pin, hide"},
		},
		{
			name:      "bool given string",
			yaml:      "version: 1\nml:\n  enabled: \"true\"\n",
			wantParts: []string{"line 3", "ml.enabled", "boolean"},
		},
		{
			name:      "flow bool given yes string",
			yaml:      "version: 1\nflow:\n  unknown_is_egress: yes\n",
			wantParts: []string{"line 3", "flow.unknown_is_egress", "boolean"},
		},
		{
			name:      "threshold zero",
			yaml:      "version: 1\nml:\n  threshold: 0\n",
			wantParts: []string{"line 3", "ml.threshold"},
		},
		{
			name:      "threshold negative",
			yaml:      "version: 1\nml:\n  threshold: -0.5\n",
			wantParts: []string{"line 3", "ml.threshold"},
		},
		{
			name:      "threshold greater than 1",
			yaml:      "version: 1\nml:\n  threshold: 1.01\n",
			wantParts: []string{"line 3", "ml.threshold"},
		},
		{
			name:      "threshold NaN",
			yaml:      "version: 1\nml:\n  threshold: .nan\n",
			wantParts: []string{"line 3", "ml.threshold"},
		},
		{
			name:      "threshold +Inf",
			yaml:      "version: 1\nml:\n  threshold: .inf\n",
			wantParts: []string{"line 3", "ml.threshold"},
		},
		{
			name:      "threshold -Inf",
			yaml:      "version: 1\nml:\n  threshold: -.inf\n",
			wantParts: []string{"line 3", "ml.threshold"},
		},
		{
			name:      "threshold string",
			yaml:      "version: 1\nml:\n  threshold: \"0.9\"\n",
			wantParts: []string{"line 3", "ml.threshold"},
		},
		{
			name:      "roots null",
			yaml:      "version: 1\nservers:\n  fs:\n    roots: null\n",
			wantParts: []string{"line 4", "servers.fs.roots", "remove the key"},
		},
		{
			name:      "roots empty list",
			yaml:      "version: 1\nservers:\n  fs:\n    roots: []\n",
			wantParts: []string{"line 4", "servers.fs.roots", "remove the key"},
		},
		{
			name:      "roots unquoted tilde is null",
			yaml:      "version: 1\nservers:\n  fs:\n    roots: [~]\n",
			wantParts: []string{"line 4", "servers.fs.roots", `"~"`},
		},
		{
			name:      "roots empty string entry",
			yaml:      "version: 1\nservers:\n  fs:\n    roots: [\"\"]\n",
			wantParts: []string{"line 4", "servers.fs.roots", `"~"`},
		},
		{
			name:      "roots ~user unsupported",
			yaml:      "version: 1\nservers:\n  fs:\n    roots: [~alice/projects]\n",
			wantParts: []string{"line 4", "servers.fs.roots", "~user"},
		},
		{
			name:      "roots control character",
			yaml:      "version: 1\nservers:\n  fs:\n    roots: [\"/x\\0y\"]\n",
			wantParts: []string{"line 4", "servers.fs.roots", "control characters"},
		},
		{
			name:      "roots relative path",
			yaml:      "version: 1\nservers:\n  fs:\n    roots: [relative/path]\n",
			wantParts: []string{"line 4", "servers.fs.roots", "absolute"},
		},
		{
			name:      "roots non-string entry",
			yaml:      "version: 1\nservers:\n  fs:\n    roots: [123]\n",
			wantParts: []string{"line 4", "servers.fs.roots"},
		},
		{
			name:      "labels unknown value",
			yaml:      "version: 1\nservers:\n  fs:\n    labels:\n      read_file: [data:secret]\n",
			wantParts: []string{"line 5", "servers.fs.labels.read_file", `"data:secret"`, "source:untrusted, data:private, sink:egress"},
		},
		{
			name:      "labels null tool value",
			yaml:      "version: 1\nservers:\n  fs:\n    labels:\n      read_file: null\n",
			wantParts: []string{"line 5", "servers.fs.labels.read_file", "null"},
		},
		{
			name:      "labels duplicate",
			yaml:      "version: 1\nservers:\n  fs:\n    labels:\n      read_file: [data:private, data:private]\n",
			wantParts: []string{"line 5", "servers.fs.labels.read_file", "duplicate"},
		},
		{
			name:      "resources null",
			yaml:      "version: 1\nservers:\n  fs:\n    resources: null\n",
			wantParts: []string{"line 4", "servers.fs.resources", "null"},
		},
		{
			name:      "resources unknown label",
			yaml:      "version: 1\nservers:\n  fs:\n    resources: [data:secret]\n",
			wantParts: []string{"line 4", "servers.fs.resources", `"data:secret"`, "source:untrusted, data:private, sink:egress"},
		},
		{
			name:      "resources duplicate label",
			yaml:      "version: 1\nservers:\n  fs:\n    resources: [data:private, data:private]\n",
			wantParts: []string{"line 4", "servers.fs.resources", "duplicate"},
		},
		{
			name:      "resources non-sequence",
			yaml:      "version: 1\nservers:\n  fs:\n    resources: data:private\n",
			wantParts: []string{"line 4", "servers.fs.resources", "list of labels"},
		},
		{
			name:      "prompts null",
			yaml:      "version: 1\nservers:\n  fs:\n    prompts: null\n",
			wantParts: []string{"line 4", "servers.fs.prompts", "null"},
		},
		{
			name:      "prompts unknown label",
			yaml:      "version: 1\nservers:\n  fs:\n    prompts: [bad:label]\n",
			wantParts: []string{"line 4", "servers.fs.prompts", `"bad:label"`},
		},
		{
			name:      "prompts duplicate label",
			yaml:      "version: 1\nservers:\n  fs:\n    prompts: [source:untrusted, source:untrusted]\n",
			wantParts: []string{"line 4", "servers.fs.prompts", "duplicate"},
		},
		{
			name:      "prompts non-sequence",
			yaml:      "version: 1\nservers:\n  fs:\n    prompts: {}\n",
			wantParts: []string{"line 4", "servers.fs.prompts", "list of labels"},
		},
		{
			name:      "egress_allow scheme",
			yaml:      "version: 1\negress_allow: [https://api.github.com]\n",
			wantParts: []string{"line 2", "egress_allow"},
		},
		{
			name:      "egress_allow path",
			yaml:      "version: 1\negress_allow: [api.github.com/repos]\n",
			wantParts: []string{"line 2", "egress_allow"},
		},
		{
			name:      "egress_allow port",
			yaml:      "version: 1\negress_allow: [api.github.com:443]\n",
			wantParts: []string{"line 2", "egress_allow"},
		},
		{
			name:      "egress_allow IP port",
			yaml:      "version: 1\negress_allow: [127.0.0.1:8080]\n",
			wantParts: []string{"line 2", "egress_allow"},
		},
		{
			name:      "egress_allow bracketed IPv6",
			yaml:      "version: 1\negress_allow: ['[::1]']\n",
			wantParts: []string{"line 2", "egress_allow"},
		},
		{
			name:      "egress_allow IPv6 zone",
			yaml:      "version: 1\negress_allow: ['fe80::1%eth0']\n",
			wantParts: []string{"line 2", "egress_allow"},
		},
		{
			name:      "egress_allow wildcard",
			yaml:      "version: 1\negress_allow: ['*.github.com']\n",
			wantParts: []string{"line 2", "egress_allow"},
		},
		{
			name:      "egress_allow spaces",
			yaml:      "version: 1\negress_allow: [' example.com']\n",
			wantParts: []string{"line 2", "egress_allow"},
		},
		{
			name:      "egress_allow empty string",
			yaml:      "version: 1\negress_allow: [\"\"]\n",
			wantParts: []string{"line 2", "egress_allow"},
		},
		{
			name:      "egress_allow null entry",
			yaml:      "version: 1\negress_allow: [null]\n",
			wantParts: []string{"line 2", "egress_allow", "null"},
		},
		{
			name:      "egress_allow malformed IP",
			yaml:      "version: 1\negress_allow: [999.999.999.999]\n",
			wantParts: []string{"line 2", "egress_allow"},
		},
		{
			name:      "empty server name",
			yaml:      "version: 1\nservers:\n  \"\": {}\n",
			wantParts: []string{"line 3", "server name"},
		},
		{
			name:      "whitespace server name",
			yaml:      "version: 1\nservers:\n  \"   \": {}\n",
			wantParts: []string{"line 3", "server name"},
		},
		{
			name:      "empty tool name",
			yaml:      "version: 1\nservers:\n  fs:\n    labels:\n      \"\": []\n",
			wantParts: []string{"line 5", "tool name"},
		},
		{
			name:      "non-string mapping key",
			yaml:      "version: 1\n123: foo\n",
			wantParts: []string{"line 2", "string"},
		},
		{
			name:      "malformed yaml",
			yaml:      "version: [1\n",
			wantParts: []string{"policy:"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := writePolicyFile(t, tc.yaml)
			_, err := Load(path)
			if err == nil {
				t.Fatalf("Load() = nil, want error for:\n%s", tc.yaml)
			}
			msg := err.Error()
			if !strings.Contains(msg, path) {
				t.Errorf("error %q does not contain file path %q", msg, path)
			}
			for _, part := range tc.wantParts {
				if !strings.Contains(msg, part) {
					t.Errorf("error %q missing %q", msg, part)
				}
			}
			for _, bad := range tc.forbidParts {
				if strings.Contains(msg, bad) {
					t.Errorf("error %q must not contain %q", msg, bad)
				}
			}
		})
	}
}

func TestLoadRootMissingHome(t *testing.T) {
	t.Setenv("AFW_HOME", t.TempDir())
	t.Setenv("HOME", "")
	path := writePolicyFile(t, "version: 1\nservers:\n  fs:\n    roots: [~/projects]\n")
	if _, err := Load(path); err == nil {
		t.Fatal("Load() = nil with empty HOME, want error")
	}

	t.Setenv("HOME", "relative/home")
	if _, err := Load(path); err == nil {
		t.Fatal("Load() = nil with relative HOME, want error")
	}
}

// checkAccepted fails if Load let through a value the rest of afw could not trust.
func checkAccepted(t *testing.T, p *Policy) {
	t.Helper()
	if p.Version != Version || !containsString(validModes, string(p.Mode)) ||
		!containsString(validTrifectaActions, string(p.OnTrifecta)) ||
		!containsString(validInjectedOutputActions, string(p.OnInjectedOutput)) ||
		!containsString(validSeverities, string(p.Detect.HideAt)) ||
		!containsString(validSidecarDownActions, string(p.ML.OnSidecarDown)) ||
		!containsString(validUnpinnedActions, string(p.Pins.OnUnpinned)) ||
		!(p.ML.Threshold > 0 && p.ML.Threshold <= 1) {
		t.Fatalf("bad setting accepted: %+v", p)
	}
	for name, srv := range p.Servers {
		if srv.Roots != nil && len(srv.Roots) == 0 {
			t.Fatalf("server %q: empty roots accepted", name)
		}
		for _, r := range srv.Roots {
			if !filepath.IsAbs(r) || r != filepath.Clean(r) {
				t.Fatalf("server %q: root %q accepted", name, r)
			}
		}
		for tool, labels := range srv.Labels {
			if labels == nil {
				t.Fatalf("server %q, tool %q: null labels accepted", name, tool)
			}
			for _, l := range labels {
				if !containsString(validLabels, l) {
					t.Fatalf("server %q, tool %q: label %q accepted", name, tool, l)
				}
			}
		}
		for _, l := range srv.Resources {
			if !containsString(validLabels, l) {
				t.Fatalf("server %q: resource label %q accepted", name, l)
			}
		}
		for _, l := range srv.Prompts {
			if !containsString(validLabels, l) {
				t.Fatalf("server %q: prompt label %q accepted", name, l)
			}
		}
	}
}

func FuzzLoad(f *testing.F) {
	seeds := []string{
		"",
		"# comment\n",
		"{}\n",
		"version: 1\n",
		"version: 1\nmode: monitor\non_trifecta: deny\non_injected_output: block\ndetect:\n  hide_at: low\nml:\n  enabled: false\n  threshold: 0.5\n  on_sidecar_down: deny\npins:\n  on_unpinned: hide\nflow:\n  unknown_is_egress: true\negress_allow: [Example.COM, 127.0.0.1, '::1']\nservers:\n  fs:\n    roots: [~/projects, /tmp]\n    labels:\n      read_file: [data:private]\n      noop: []\n  empty:\n",
		"version: 1\n---\nversion: 1\n",
		"a: &a [*a]\n",
		"version: 1\nservers:\n  fs:\n    roots: [~]\n",
		"version: 1\nml:\n  threshold: .nan\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Setenv("HOME", "/home/user")
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := parse(data, "afw.yaml")
		if err == nil {
			checkAccepted(t, p)
		}
	})
}
