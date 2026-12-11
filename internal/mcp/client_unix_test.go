//go:build unix

package mcp

import (
	"context"
	"testing"
	"time"
)

// A launcher like npx runs the real server as its child. Killing the
// launcher leaves the child holding stdout; Close must still return.
func TestCloseReturnsWhenGrandchildHoldsStdout(t *testing.T) {
	old := closeGrace
	closeGrace = 200 * time.Millisecond
	t.Cleanup(func() { closeGrace = old })

	c, err := Start(context.Background(), []string{"sh", "-c", "sleep 20 & sleep 20"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hung while a grandchild held stdout")
	}
}
