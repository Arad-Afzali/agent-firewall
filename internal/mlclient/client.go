// Package mlclient talks to the optional afw-sidecar prompt-injection scoring
// service over a unix domain socket (ARCHITECTURE section 12). It never opens
// a network connection.
package mlclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/Arad-Afzali/agent-firewall/internal/paths"
)

const (
	// DefaultTimeout is the per-request deadline for sidecar calls
	// (ARCHITECTURE section 12).
	DefaultTimeout = 2 * time.Second

	// DefaultMaxCacheEntries caps cached text-hash scores to keep memory bounded
	// in long-lived proxies while effectively caching for the life of a session.
	DefaultMaxCacheEntries = 65536

	socketFilename   = "sidecar.sock"
	maxResponseBytes = 4 << 20
	baseURL          = "http://afw-sidecar"
)

// ErrUnavailable is returned (usually wrapped) whenever the sidecar socket is
// missing, a request times out, or the sidecar returns an error or invalid
// response. Callers log sidecar.down once and apply ml.on_sidecar_down.
var ErrUnavailable = errors.New("mlclient: sidecar unavailable")

// DefaultSocketPath returns the sidecar unix socket path from ARCHITECTURE
// section 3 ($XDG_RUNTIME_DIR/afw/sidecar.sock, falling back to StateDir, or
// $AFW_HOME/run/sidecar.sock when AFW_HOME is set).
func DefaultSocketPath() (string, error) {
	dir, err := paths.RuntimeDir()
	if err != nil {
		return "", fmt.Errorf("mlclient: runtime dir: %w", err)
	}
	return filepath.Join(dir, socketFilename), nil
}

// Option configures a Client.
type Option func(*Client)

// WithTimeout sets the per-request timeout. Non-positive durations are ignored.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithMaxCacheEntries sets the maximum number of cached text hashes.
// Non-positive values keep DefaultMaxCacheEntries.
func WithMaxCacheEntries(n int) Option {
	return func(c *Client) {
		if n > 0 {
			c.maxCache = n
		}
	}
}

// Client calls afw-sidecar over a unix socket and caches scores by SHA-256 of
// the input text. It is safe for concurrent use.
type Client struct {
	socketPath string
	timeout    time.Duration
	maxCache   int
	httpClient *http.Client
	transport  *http.Transport

	mu    sync.RWMutex
	cache map[[32]byte]float64
	order [][32]byte // FIFO eviction ring once len(cache) reaches maxCache
	head  int
}

// New creates a Client targeting socketPath over a unix domain socket.
func New(socketPath string, opts ...Option) *Client {
	dialer := &net.Dialer{Timeout: DefaultTimeout}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if socketPath == "" {
				return nil, errors.New("empty socket path")
			}
			return dialer.DialContext(ctx, "unix", socketPath)
		},
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	}
	c := &Client{
		socketPath: socketPath,
		timeout:    DefaultTimeout,
		maxCache:   DefaultMaxCacheEntries,
		transport:  tr,
		httpClient: &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		cache: make(map[[32]byte]float64),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	dialer.Timeout = c.timeout
	return c
}

// NewDefault creates a Client targeting DefaultSocketPath().
func NewDefault(opts ...Option) (*Client, error) {
	p, err := DefaultSocketPath()
	if err != nil {
		return nil, err
	}
	return New(p, opts...), nil
}

// SocketPath returns the unix socket path configured for this client.
func (c *Client) SocketPath() string {
	return c.socketPath
}

// Close releases any idle unix-socket connections held by the client.
func (c *Client) Close() error {
	c.transport.CloseIdleConnections()
	return nil
}

type healthResponse struct {
	Model string `json:"model"`
}

// Health calls GET /health and returns the sidecar's loaded model ID.
func (c *Client) Health(ctx context.Context) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL+"/health", nil)
	if err != nil {
		return "", fmt.Errorf("%w: build request: %v", ErrUnavailable, err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer resp.Body.Close()

	body, err := readBounded(resp.Body)
	if err != nil {
		return "", fmt.Errorf("%w: read health: %v", ErrUnavailable, err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: health status %d", ErrUnavailable, resp.StatusCode)
	}
	var hr healthResponse
	if err := decodeSingleJSON(body, &hr); err != nil {
		return "", fmt.Errorf("%w: decode health: %v", ErrUnavailable, err)
	}
	if hr.Model == "" {
		return "", fmt.Errorf("%w: health response missing model", ErrUnavailable)
	}
	return hr.Model, nil
}

type scoreRequest struct {
	Texts []string `json:"texts"`
}

type scoreResponse struct {
	Scores []float64 `json:"scores"`
	Model  string    `json:"model"`
}

// Score returns one prompt-injection probability in [0, 1] for each element of
// texts. Scores are cached by SHA-256 of the text; cached entries are served
// without contacting the sidecar. Any transport, timeout, HTTP, or protocol
// failure returns an error wrapping ErrUnavailable.
func (c *Client) Score(ctx context.Context, texts []string) ([]float64, error) {
	if len(texts) == 0 {
		return nil, nil
	}

	out := make([]float64, len(texts))
	hashes := make([][32]byte, len(texts))
	for i, text := range texts {
		hashes[i] = sha256.Sum256([]byte(text))
	}

	// Deduplicate uncached texts within one call so repeated strings are scored once.
	var uncached []string
	var uncachedHashes [][32]byte
	pendingIdx := make(map[[32]byte]int)

	c.mu.RLock()
	for i, h := range hashes {
		if s, ok := c.cache[h]; ok {
			out[i] = s
			continue
		}
		if _, seen := pendingIdx[h]; !seen {
			pendingIdx[h] = len(uncached)
			uncached = append(uncached, texts[i])
			uncachedHashes = append(uncachedHashes, h)
		}
	}
	c.mu.RUnlock()

	if len(uncached) == 0 {
		return out, nil
	}

	scores, err := c.fetchScores(ctx, uncached)
	if err != nil {
		return nil, err
	}

	c.storeBatch(uncachedHashes, scores)

	for i, h := range hashes {
		if idx, ok := pendingIdx[h]; ok {
			out[i] = scores[idx]
		}
	}
	return out, nil
}

func (c *Client) fetchScores(ctx context.Context, texts []string) ([]float64, error) {
	payload, err := json.Marshal(scoreRequest{Texts: texts})
	if err != nil {
		return nil, fmt.Errorf("%w: encode request: %v", ErrUnavailable, err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, baseURL+"/score", bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("%w: build request: %v", ErrUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer resp.Body.Close()

	body, err := readBounded(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: read response: %v", ErrUnavailable, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: score status %d", ErrUnavailable, resp.StatusCode)
	}

	var sr scoreResponse
	if err := decodeSingleJSON(body, &sr); err != nil {
		return nil, fmt.Errorf("%w: decode response: %v", ErrUnavailable, err)
	}
	if len(sr.Scores) != len(texts) {
		return nil, fmt.Errorf("%w: got %d scores for %d texts", ErrUnavailable, len(sr.Scores), len(texts))
	}
	for i, s := range sr.Scores {
		if math.IsNaN(s) || math.IsInf(s, 0) || s < 0 || s > 1 {
			return nil, fmt.Errorf("%w: score[%d] out of range: %v", ErrUnavailable, i, s)
		}
	}
	return sr.Scores, nil
}

func (c *Client) storeBatch(hashes [][32]byte, scores []float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, h := range hashes {
		if _, exists := c.cache[h]; exists {
			c.cache[h] = scores[i]
			continue
		}
		if len(c.cache) >= c.maxCache {
			evict := c.order[c.head]
			delete(c.cache, evict)
			c.order[c.head] = h
			c.head = (c.head + 1) % c.maxCache
		} else {
			c.order = append(c.order, h)
		}
		c.cache[h] = scores[i]
	}
}

func readBounded(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxResponseBytes {
		return nil, fmt.Errorf("response exceeds %d bytes", maxResponseBytes)
	}
	return b, nil
}

func decodeSingleJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data after JSON value")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}
