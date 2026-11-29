package edge

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ideonlab/connect/shared/transport"
)

// Regression: a connected snapshot is static, so request-path updates skip
// the status write. The periodic heartbeat must still rewrite status.json:
// the Home Assistant integration reads its mtime as agent liveness and
// reports agent_unavailable/stale_status once the file ages past its limit.
func TestHeartbeatRefreshesUnchangedStatus(t *testing.T) {
	dir := t.TempDir()
	a, err := New(Config{StateDir: dir, Upstream: "http://127.0.0.1:9", ManagementAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	a.base = context.Background()
	a.update(func(s *Snapshot) { s.Tunnel = "connected" })
	path := filepath.Join(dir, fileStatus)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// Age the file beyond any plausible liveness window.
	old := time.Now().Add(-2 * time.Minute)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}

	// The request-path write skip must stay in place for unchanged snapshots.
	a.update(func(*Snapshot) {})
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !st.ModTime().Equal(old) {
		t.Fatal("unchanged update rewrote status; per-request write skip lost")
	}

	// The maintenance heartbeat refreshes mtime without changing content.
	a.heartbeat(context.Background())
	st, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !st.ModTime().After(old) {
		t.Fatal("heartbeat did not refresh status mtime; HA would see stale_status")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("heartbeat changed the snapshot content")
	}
}

// The maintenance loop itself must keep the file fresh while the tunnel is
// connected and the snapshot never changes (no reconnect, no state churn).
func TestMaintenanceLoopKeepsConnectedStatusFresh(t *testing.T) {
	dir := t.TempDir()
	seedTransport(t, dir, "127.0.0.1:9", "home.example")
	a, err := New(Config{
		StateDir: dir, Upstream: "http://127.0.0.1:9", ManagementAddr: "127.0.0.1:0",
		Dial: dialFunc(func(context.Context, transport.Credentials) (transport.Session, error) { return blockSession{}, nil }),
	})
	if err != nil {
		t.Fatal(err)
	}
	a.maintainEvery = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	path := filepath.Join(dir, fileStatus)
	deadline := time.Now().Add(2 * time.Second)
	for {
		snap, err := ReadStatus(dir)
		if err == nil && snap.Tunnel == "connected" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("tunnel did not reach connected")
		}
		time.Sleep(time.Millisecond)
	}
	old := time.Now().Add(-2 * time.Minute)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.ModTime().After(old) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("maintenance loop did not refresh status.json while connected")
		}
		time.Sleep(time.Millisecond)
	}
	if got := a.reconnects.Load(); got != 0 {
		t.Fatalf("unexpected reconnects: %d", got)
	}
	snap, err := ReadStatus(dir)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Tunnel != "connected" {
		t.Fatalf("tunnel state churn: %q", snap.Tunnel)
	}
}
