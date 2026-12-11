package pin

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func lockPath(t *testing.T) string { return filepath.Join(t.TempDir(), "sub", "afw.lock") }

func TestLoadMissing(t *testing.T) {
	f, err := Load(lockPath(t))
	if err != nil || f.Version != 1 || len(f.Servers) != 0 || f.Servers == nil {
		t.Errorf("f = %+v, err = %v", f, err)
	}
}

func TestLoadCorrupt(t *testing.T) {
	tests := map[string]string{
		"empty":              ``,
		"not json":           `{"version":1,`,
		"version 2":          `{"version":2,"servers":{}}`,
		"no version":         `{"servers":{}}`,
		"unknown top key":    `{"version":1,"servers":{},"extra":1}`,
		"unknown server key": `{"version":1,"servers":{"a":{"command_sha256":"x","pinned_at":"y","tools":{},"z":1}}}`,
		"null server":        `{"version":1,"servers":{"a":null}}`,
		"trailing data":      `{"version":1,"servers":{}} {}`,
		"wrong type":         `{"version":1,"servers":{"a":{"tools":{"t":5}}}}`,
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			p := lockPath(t)
			os.MkdirAll(filepath.Dir(p), 0o700)
			os.WriteFile(p, []byte(content), 0o600)
			if _, err := Load(p); !errors.Is(err, ErrCorrupt) {
				t.Errorf("err = %v, want ErrCorrupt", err)
			}
		})
	}
}

func TestLoadUnreadable(t *testing.T) {
	p := lockPath(t)
	os.MkdirAll(p, 0o700) // a directory where the file should be
	if _, err := Load(p); !errors.Is(err, ErrCorrupt) {
		t.Errorf("err = %v, want ErrCorrupt", err)
	}
}

func TestUpdateRoundTrip(t *testing.T) {
	p := lockPath(t)
	err := Update(p, func(f *File) error {
		f.Servers["s"] = &Server{CommandSHA256: CommandHash([]string{"a", "b"}), PinnedAt: "2026-01-01T00:00:00Z", Tools: map[string]string{"t": "sha256:x"}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	f, err := Load(p)
	if err != nil || f.Servers["s"].Tools["t"] != "sha256:x" {
		t.Fatalf("f = %+v, err = %v", f, err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", st.Mode())
	}
}

func TestUpdateNoChangeAndError(t *testing.T) {
	p := lockPath(t)
	if err := Update(p, func(*File) error { return ErrNoChange }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Error("file written on ErrNoChange")
	}
	boom := errors.New("boom")
	if err := Update(p, func(*File) error { return boom }); !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
}

func TestUpdateConcurrent(t *testing.T) {
	p := lockPath(t)
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- Update(p, func(f *File) error {
				f.Servers[fmt.Sprintf("s%d", i)] = &Server{Tools: map[string]string{}}
				return nil
			})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	f, err := Load(p)
	if err != nil || len(f.Servers) != 10 {
		t.Errorf("servers = %d, err = %v", len(f.Servers), err)
	}
}

func TestUpdateLeavesCorruptFileAlone(t *testing.T) {
	p := lockPath(t)
	os.MkdirAll(filepath.Dir(p), 0o700)
	content := []byte(`{"version":7,"servers":{}}`)
	os.WriteFile(p, content, 0o600)
	called := false
	err := Update(p, func(*File) error { called = true; return nil })
	if !errors.Is(err, ErrCorrupt) || called {
		t.Errorf("err = %v, called = %v", err, called)
	}
	got, _ := os.ReadFile(p)
	if string(got) != string(content) {
		t.Errorf("file changed: %q", got)
	}
}

func TestCommandHash(t *testing.T) {
	if CommandHash([]string{"a b"}) == CommandHash([]string{"a", "b"}) {
		t.Error("ambiguous")
	}
	if CommandHash([]string{"a", "b"}) != CommandHash([]string{"a", "b"}) {
		t.Error("unstable")
	}
}
