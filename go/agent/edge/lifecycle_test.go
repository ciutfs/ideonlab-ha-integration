package edge

import (
	"context"
	"crypto"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ideonlab/connect/shared/pki"
	"github.com/ideonlab/connect/shared/transport"
)

type issuerFunc func(context.Context, string, crypto.Signer) ([]byte, []byte, time.Time, error)

func (f issuerFunc) Issue(ctx context.Context, host string, key crypto.Signer) ([]byte, []byte, time.Time, error) {
	return f(ctx, host, key)
}

func TestStateLockHasSingleOwnerAndSurvivesReset(t *testing.T) {
	dir := t.TempDir()
	first, err := LockState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := Reset(dir); err != nil {
		t.Fatal(err)
	}
	if second, err := LockState(dir); err == nil {
		second.Close()
		t.Fatal("second owner acquired the identity")
	}
	first.Close()
	next, err := LockState(dir)
	if err != nil {
		t.Fatal(err)
	}
	next.Close()
}

func TestIdleAgentDoesNotProbeUpstream(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			calls.Add(1)
			c.Close()
		}
	}()
	a, err := New(Config{StateDir: t.TempDir(), Upstream: "http://" + ln.Addr().String(), ManagementAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if err := a.Run(ctx); err != nil {
		t.Fatal(err)
	}
	ln.Close()
	<-done
	if calls.Load() != 0 {
		t.Fatalf("synthetic upstream connections: %d", calls.Load())
	}
}

func TestUpstreamObservationRequiresAUserRequest(t *testing.T) {
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer up.Close()
	a, err := New(Config{StateDir: t.TempDir(), Upstream: up.URL})
	if err != nil {
		t.Fatal(err)
	}
	a.proxy.SetHostname("home.example")
	if a.snap.Upstream != "unknown" {
		t.Fatal(a.snap)
	}
	r := httptest.NewRequest("GET", "https://home.example/", nil)
	r.RemoteAddr = "203.0.113.9:1234"
	w := httptest.NewRecorder()
	a.proxy.ServeHTTP(w, r)
	if calls.Load() != 1 || w.Code != http.StatusUnauthorized || a.snap.Upstream != "ok" || a.snap.ProxyTrust != "not_checked" {
		t.Fatalf("requests %d, status %d, snapshot %+v", calls.Load(), w.Code, a.snap)
	}
}

func TestPublicIdentityIsReusedAcrossAgentRestart(t *testing.T) {
	dir := t.TempDir()
	seedTransport(t, dir, "127.0.0.1:9", "home.example")
	ca, err := pki.Generate(365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	issuer := issuerFunc(func(_ context.Context, host string, _ crypto.Signer) ([]byte, []byte, time.Time, error) {
		calls++
		cert, key, err := ca.IssueServer([]string{host}, 90*24*time.Hour)
		return cert, key, time.Now().Add(90 * 24 * time.Hour), err
	})
	cfg := Config{StateDir: dir, Upstream: "http://127.0.0.1:9", Issuer: issuer}
	first, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	first.renew(context.Background())
	before, err := os.ReadFile(filepath.Join(dir, filePublicPEM))
	if err != nil {
		t.Fatal(err)
	}
	second, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	second.renew(context.Background())
	after, _ := os.ReadFile(filepath.Join(dir, filePublicPEM))
	if calls != 1 || string(before) != string(after) {
		t.Fatalf("certificate reissued %d times", calls)
	}
}

func TestEnrollmentWakesCertificateMaintenanceImmediately(t *testing.T) {
	dir := t.TempDir()
	issued := make(chan struct{}, 1)
	a, err := New(Config{
		StateDir: dir, Upstream: "http://127.0.0.1:9", ManagementAddr: "127.0.0.1:0",
		Dial: dialFunc(func(context.Context, transport.Credentials) (transport.Session, error) { return blockSession{}, nil }),
		Issuer: issuerFunc(func(context.Context, string, crypto.Signer) ([]byte, []byte, time.Time, error) {
			issued <- struct{}{}
			return nil, nil, time.Time{}, errors.New("test issuer")
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := ReadStatus(dir); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("maintenance did not start")
		}
		time.Sleep(time.Millisecond)
	}
	seedTransport(t, dir, "127.0.0.1:9", "home.example")
	if err := a.reload(); err != nil {
		t.Fatal(err)
	}
	a.wakeUp()
	select {
	case <-issued:
	case <-time.After(time.Second):
		t.Fatal("certificate issuance waited for polling tick")
	}
}

func TestConcurrentSnapshotsDoNotShareTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := WriteStatus(dir, Snapshot{Tunnel: "connected"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if _, err := ReadStatus(dir); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temporary files leaked: %d", len(entries))
	}
}
