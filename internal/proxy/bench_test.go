package proxy

import (
	"context"
	"io"
	"strings"
	"testing"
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
