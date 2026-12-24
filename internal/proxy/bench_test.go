package proxy

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Arad-Afzali/agent-firewall/internal/flow"
	"github.com/Arad-Afzali/agent-firewall/internal/policy"
)

// BenchmarkPipeline sends one tools/call request and its response through the
// two pumps with the no-op inspector. Each op is one request plus one
// response; the pumps read from memory, so this is the proxy's own cost.
func BenchmarkPipeline(b *testing.B) {
	const req = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello world"}}}` + "\n"
	const resp = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hello world"}]}}` + "\n"
	p := newProxy(Options{}, io.Discard, io.Discard)
	ctx := context.Background()
	// One stream of b.N lines per pump, so the reader's setup is not counted.
	in := strings.NewReader(strings.Repeat(req, b.N))
	out := strings.NewReader(strings.Repeat(resp, b.N))
	b.ReportAllocs()
	b.ResetTimer()
	if err := p.pumpClient(ctx, in); err != nil {
		b.Fatal(err)
	}
	if err := p.pumpServer(ctx, out); err != nil {
		b.Fatal(err)
	}
}

// BenchmarkPipelineFull runs the same tools/call request and response through
// the full rule chain (PinInspector + FlowInspector with default detectors,
// policy, FileStore and Approvals).
func BenchmarkPipelineFull(b *testing.B) {
	const listReq = `{"jsonrpc":"2.0","id":0,"method":"tools/list"}` + "\n"
	const listResp = `{"jsonrpc":"2.0","id":0,"result":{"tools":[{"name":"echo","description":"Return the given text unchanged.","inputSchema":{"type":"object"}}]}}` + "\n"
	const req = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello world"}}}` + "\n"
	const resp = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hello world"}]}}` + "\n"

	dir := b.TempDir()
	cmd := []string{"benign"}
	pi, err := NewPinInspector(PinConfig{
		Server: "benign", Session: "s-bench", Command: cmd,
		LockPath: filepath.Join(dir, "afw.lock"), Mode: Enforce,
	})
	if err != nil {
		b.Fatal(err)
	}
	store, err := flow.NewFileStore(filepath.Join(dir, "sessions"), "s-bench")
	if err != nil {
		b.Fatal(err)
	}
	approvals, err := flow.NewApprovals(filepath.Join(dir, "allow"))
	if err != nil {
		b.Fatal(err)
	}
	fi, err := NewFlowInspector(FlowConfig{
		Server: "benign", Command: cmd, Dir: dir, Policy: policy.Default(),
		Store: store, Approvals: approvals, Session: "s-bench", Mode: Enforce,
	})
	if err != nil {
		b.Fatal(err)
	}

	p := newProxy(Options{
		Name: "benign", Session: "s-bench", Mode: Enforce, Inspector: Chain(pi, fi),
	}, io.Discard, io.Discard)
	ctx := context.Background()
	// Prime the list once so echo is pinned and remembered as visible.
	if err := p.pumpClient(ctx, strings.NewReader(listReq)); err != nil {
		b.Fatal(err)
	}
	if err := p.pumpServer(ctx, strings.NewReader(listResp)); err != nil {
		b.Fatal(err)
	}

	in := strings.NewReader(strings.Repeat(req, b.N))
	out := strings.NewReader(strings.Repeat(resp, b.N))
	b.ReportAllocs()
	b.ResetTimer()
	if err := p.pumpClient(ctx, in); err != nil {
		b.Fatal(err)
	}
	if err := p.pumpServer(ctx, out); err != nil {
		b.Fatal(err)
	}
}
