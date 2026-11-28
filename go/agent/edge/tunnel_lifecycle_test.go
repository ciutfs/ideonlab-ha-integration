package edge

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ideonlab/connect/shared/transport"
)

// lossSession is a tunnel double that ends when the test closes it, reporting
// a peer close as the transport cause.
type lossSession struct {
	closed chan struct{}
	once   sync.Once
}

func newLossSession() *lossSession { return &lossSession{closed: make(chan struct{})} }

func (s *lossSession) Accept(ctx context.Context) (net.Conn, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.closed:
		return nil, errors.New("session shutdown")
	}
}

func (s *lossSession) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func (s *lossSession) TransportErr() error { return io.EOF }

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestTunnelLossReasonAndReconnectCounter(t *testing.T) {
	dir := t.TempDir()
	seedTransport(t, dir, "127.0.0.1:9", "mine.example")
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	var mu sync.Mutex
	var first *lossSession
	agent, err := New(Config{
		StateDir: dir, Upstream: up.URL, ManagementAddr: "127.0.0.1:0",
		BackoffMin: 10 * time.Millisecond, BackoffMax: 20 * time.Millisecond,
		Dial: dialFunc(func(context.Context, transport.Credentials) (transport.Session, error) {
			mu.Lock()
			defer mu.Unlock()
			s := newLossSession()
			if first == nil {
				first = s
			}
			return s, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	var logs syncBuffer
	agent.log = slog.New(slog.NewTextHandler(&logs, nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = agent.Run(ctx)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for agent.reconnects.Load() == 0 && time.Now().Before(deadline) {
		mu.Lock()
		s := first
		mu.Unlock()
		if s != nil {
			_ = s.Close()
		}
		time.Sleep(10 * time.Millisecond)
	}
	if agent.reconnects.Load() == 0 {
		t.Fatal("tunnel loss did not increment the reconnect counter")
	}
	// Let the reconnect settle so the graceful shutdown path is also logged.
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("agent did not stop")
	}
	out := logs.String()
	for _, want := range []string{
		"tunnel connected",
		"tunnel disconnected",
		"reason=peer_closed",
		"reconnects=1",
		"bytes_in=",
		"bytes_out=",
		"uptime_ms=",
		"connection_id=",
		"tunnel_id=",
		"reason=graceful_shutdown",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lifecycle log missing %q\nlogs:\n%s", want, out)
		}
	}
}

func TestCountConnAccountsTraffic(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	var in, out atomic.Int64
	c := countConn{Conn: left, in: &in, out: &out}
	go func() { _, _ = c.Write([]byte("abcd")) }()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(right, buf); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = right.Write([]byte("xy")) }()
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		t.Fatal(err)
	}
	// net.Pipe completes a Write once the reader consumed the bytes; the
	// counter is incremented right after, so wait for it instead of racing.
	deadline := time.Now().Add(time.Second)
	for out.Load() != 4 || in.Load() != 2 {
		if time.Now().After(deadline) {
			t.Fatalf("traffic counters in=%d out=%d", in.Load(), out.Load())
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSessionLossReasonFallback(t *testing.T) {
	if got := sessionLossReason(blockSession{}); got != "tunnel_lost" {
		t.Fatalf("fallback reason %q", got)
	}
	if got := sessionLossReason(newLossSession()); got != "peer_closed" {
		t.Fatalf("peer close reason %q", got)
	}
}
