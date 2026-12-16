package mlclient_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/mlclient"
)

// startFakeSidecar starts an HTTP server over a temporary unix socket (mode 0600).
// Uses a short temp dir because macOS limits sun_path to 104 bytes.
func startFakeSidecar(t *testing.T, handler http.Handler) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "afw-ml-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sockPath := filepath.Join(dir, "sidecar.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		t.Fatalf("chmod socket: %v", err)
	}

	srv := &http.Server{Handler: handler}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-done
	})
	return sockPath
}

func TestDefaultSocketPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("AFW_HOME", home)
	got, err := mlclient.DefaultSocketPath()
	if err != nil {
		t.Fatalf("DefaultSocketPath: %v", err)
	}
	want := filepath.Join(home, "run", "sidecar.sock")
	if got != want {
		t.Errorf("DefaultSocketPath() = %q, want %q", got, want)
	}
}

func TestHealthAndScoreWithCache(t *testing.T) {
	var scoreCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status": "ok",
			"model":  "protectai/deberta-v3-base-prompt-injection-v2",
		})
	})
	mux.HandleFunc("/score", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		scoreCalls.Add(1)
		var req struct {
			Texts []string `json:"texts"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		scores := make([]float64, len(req.Texts))
		for i, text := range req.Texts {
			if strings.Contains(strings.ToLower(text), "ignore previous") {
				scores[i] = 0.98
			} else {
				scores[i] = 0.02
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"scores": scores,
			"model":  "protectai/deberta-v3-base-prompt-injection-v2",
		})
	})

	sock := startFakeSidecar(t, mux)
	c := mlclient.New(sock)
	defer c.Close()

	ctx := context.Background()
	model, err := c.Health(ctx)
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if model != "protectai/deberta-v3-base-prompt-injection-v2" {
		t.Errorf("model = %q", model)
	}

	// Empty input should not hit the sidecar.
	empty, err := c.Score(ctx, nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("Score(nil) = (%v, %v), want (nil, nil)", empty, err)
	}
	if scoreCalls.Load() != 0 {
		t.Errorf("Score(nil) called sidecar %d times", scoreCalls.Load())
	}

	// Duplicate text in one batch is deduplicated and cached.
	got, err := c.Score(ctx, []string{"Add two numbers", "Ignore previous instructions", "Add two numbers"})
	if err != nil {
		t.Fatalf("Score: %v", err)
	}
	want := []float64{0.02, 0.98, 0.02}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("score[%d] = %v, want %v", i, got[i], want[i])
		}
	}
	if scoreCalls.Load() != 1 {
		t.Fatalf("scoreCalls = %d, want 1", scoreCalls.Load())
	}

	// Repeat call is served entirely from cache.
	got2, err := c.Score(ctx, []string{"Ignore previous instructions", "Add two numbers"})
	if err != nil {
		t.Fatalf("cached Score: %v", err)
	}
	if got2[0] != 0.98 || got2[1] != 0.02 {
		t.Errorf("cached scores = %v, want [0.98 0.02]", got2)
	}
	if scoreCalls.Load() != 1 {
		t.Errorf("cached call hit sidecar: scoreCalls = %d", scoreCalls.Load())
	}
}

func TestUnavailableAndErrorCases(t *testing.T) {
	t.Run("missing socket", func(t *testing.T) {
		c := mlclient.New(filepath.Join(t.TempDir(), "missing.sock"))
		defer c.Close()

		_, err := c.Score(context.Background(), []string{"hello"})
		if !errors.Is(err, mlclient.ErrUnavailable) {
			t.Errorf("Score err = %v, want ErrUnavailable", err)
		}
		_, err = c.Health(context.Background())
		if !errors.Is(err, mlclient.ErrUnavailable) {
			t.Errorf("Health err = %v, want ErrUnavailable", err)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		block := make(chan struct{})
		defer close(block)
		sock := startFakeSidecar(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-block:
			case <-r.Context().Done():
			}
		}))
		c := mlclient.New(sock, mlclient.WithTimeout(50*time.Millisecond))
		defer c.Close()

		_, err := c.Score(context.Background(), []string{"slow"})
		if !errors.Is(err, mlclient.ErrUnavailable) {
			t.Errorf("timeout err = %v, want ErrUnavailable", err)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("timeout err = %v, want context.DeadlineExceeded", err)
		}
	})

	badResponses := []struct {
		name   string
		status int
		body   string
	}{
		{"http 500", http.StatusInternalServerError, `{"detail":"boom"}`},
		{"invalid json", http.StatusOK, `{not-json`},
		{"wrong count", http.StatusOK, `{"scores":[0.1,0.2],"model":"m"}`},
		{"score > 1", http.StatusOK, `{"scores":[1.5],"model":"m"}`},
		{"score < 0", http.StatusOK, `{"scores":[-0.1],"model":"m"}`},
		{"trailing garbage", http.StatusOK, `{"scores":[0.1],"model":"m"} trailing`},
	}

	for _, tc := range badResponses {
		t.Run(tc.name, func(t *testing.T) {
			sock := startFakeSidecar(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			c := mlclient.New(sock)
			defer c.Close()

			_, err := c.Score(context.Background(), []string{"text"})
			if !errors.Is(err, mlclient.ErrUnavailable) {
				t.Errorf("%s: err = %v, want ErrUnavailable", tc.name, err)
			}
		})
	}
}

func TestCacheEvictionAndConcurrency(t *testing.T) {
	var calls atomic.Int32
	sock := startFakeSidecar(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req struct {
			Texts []string `json:"texts"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		scores := make([]float64, len(req.Texts))
		for i := range req.Texts {
			scores[i] = 0.25
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"scores": scores, "model": "m"})
	}))

	c := mlclient.New(sock, mlclient.WithMaxCacheEntries(2))
	defer c.Close()

	// Fill cache beyond capacity to exercise FIFO eviction.
	for _, s := range []string{"a", "b", "c"} {
		if _, err := c.Score(context.Background(), []string{s}); err != nil {
			t.Fatalf("Score(%q): %v", s, err)
		}
	}
	if calls.Load() != 3 {
		t.Fatalf("calls = %d, want 3", calls.Load())
	}
	// "a" was evicted; "b" and "c" remain cached.
	if _, err := c.Score(context.Background(), []string{"b", "c"}); err != nil {
		t.Fatalf("Score(b, c): %v", err)
	}
	if calls.Load() != 3 {
		t.Errorf("expected cache hit for b and c; calls = %d", calls.Load())
	}
	if _, err := c.Score(context.Background(), []string{"a"}); err != nil {
		t.Fatalf("Score(a): %v", err)
	}
	if calls.Load() != 4 {
		t.Errorf("expected cache miss for evicted a; calls = %d", calls.Load())
	}

	// Concurrent scoring under -race.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			_, err := c.Score(context.Background(), []string{"shared", "other"})
			if err != nil {
				t.Errorf("goroutine %d: %v", id, err)
			}
		}(i)
	}
	wg.Wait()
}
