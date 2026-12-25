package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDefault(t *testing.T) {
	p := Default()
	checkAccepted(t, p)
	want := &Policy{
		Version:          1,
		Mode:             ModeEnforce,
		OnTrifecta:       TrifectaAsk,
		OnInjectedOutput: InjectedOutputTaint,
		Detect:           Detect{HideAt: SeverityHigh},
		ML: ML{
			Enabled:       true,
			Threshold:     0.999,
			OnSidecarDown: SidecarDownWarn,
		},
		Pins:        Pins{OnUnpinned: UnpinnedPin},
		Flow:        Flow{UnknownIsEgress: false},
		EgressAllow: []string{},
		Servers:     map[string]Server{},
	}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("Default() = %+v, want %+v", p, want)
	}

	// Mutating one Default value must not affect subsequent calls.
	p.Mode = ModeMonitor
	p.EgressAllow = append(p.EgressAllow, "example.com")
	p.Servers["fs"] = Server{Roots: []string{"/tmp"}}
	p2 := Default()
	if !reflect.DeepEqual(p2, want) {
		t.Fatalf("second Default() mutated: %+v", p2)
	}
}

func TestDefaultPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("AFW_HOME", home)
	t.Setenv("HOME", home)

	got, err := DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath() error = %v", err)
	}
	want := filepath.Join(home, "config", "afw.yaml")
	if got != want {
		t.Fatalf("DefaultPath() = %q, want %q", got, want)
	}
}

func TestDefaultPathError(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AFW_HOME", file)
	if _, err := DefaultPath(); err == nil {
		t.Fatal("DefaultPath() = nil, want error when AFW_HOME is a file")
	}
}
