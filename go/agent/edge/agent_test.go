package edge

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ideonlab/connect/shared/pki"
	"github.com/ideonlab/connect/shared/transport"
)

func TestRemoteConfigCannotRetargetUpstream(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	dir := t.TempDir()
	agent, err := New(Config{StateDir: dir, Upstream: up.URL, ManagementAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	agent.applyRemote(remoteConfig{
		GatewayAddr:   "127.0.0.1:9",
		Hostname:      "mine.example",
		LocalUpstream: "http://169.254.169.254/",
	})
	if strings.Contains(agent.proxy.Upstream(), "169.254.169.254") {
		t.Fatal("control plane selected the upstream")
	}
	if agent.proxy.Upstream() != up.URL {
		t.Fatalf("upstream %s", agent.proxy.Upstream())
	}
	if agent.proxy.Hostname() != "mine.example" {
		t.Fatal(agent.proxy.Hostname())
	}
}

func TestMetadataErrorDoesNotDropTheSession(t *testing.T) {
	dir := t.TempDir()
	seedTransport(t, dir, "127.0.0.1:9", "mine.example")
	var accepts atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	agent, err := New(Config{
		StateDir: dir, Upstream: up.URL, ManagementAddr: "127.0.0.1:0",
		BackoffMin: 10 * time.Millisecond, BackoffMax: 20 * time.Millisecond,
		Dial: dialFunc(func(context.Context, transport.Credentials) (transport.Session, error) {
			return &scriptSession{accepts: &accepts}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = agent.Run(ctx)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for accepts.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if accepts.Load() < 2 {
		t.Fatalf("accepts %d", accepts.Load())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("agent did not stop")
	}
}

func TestRunReleasesGoroutines(t *testing.T) {
	dir := t.TempDir()
	seedTransport(t, dir, "127.0.0.1:9", "mine.example")
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	agent, err := New(Config{
		StateDir: dir, Upstream: up.URL, ManagementAddr: "127.0.0.1:0",
		Dial: dialFunc(func(context.Context, transport.Credentials) (transport.Session, error) {
			return blockSession{}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = agent.Run(ctx)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("agent did not stop")
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > before+2 {
		t.Fatalf("goroutines before %d after %d", before, got)
	}
}

func TestManagementMustStayLocal(t *testing.T) {
	_, err := New(Config{StateDir: t.TempDir(), Upstream: "http://127.0.0.1:9", ManagementAddr: "0.0.0.0:8099"})
	if err == nil {
		t.Fatal("unrestricted management listener was allowed")
	}
}

type dialFunc func(context.Context, transport.Credentials) (transport.Session, error)

func (f dialFunc) Dial(ctx context.Context, cred transport.Credentials) (transport.Session, error) {
	return f(ctx, cred)
}

type scriptSession struct{ accepts *atomic.Int32 }

func (s *scriptSession) Accept(ctx context.Context) (net.Conn, error) {
	if s.accepts.Add(1) == 1 {
		return nil, transport.ErrMetadata
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (s *scriptSession) Close() error { return nil }

type blockSession struct{}

func (blockSession) Accept(ctx context.Context) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (blockSession) Close() error { return nil }

func seedTransport(t *testing.T, dir, gateway, host string) {
	t.Helper()
	ca, err := pki.Generate(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, csrPEM, err := pki.GenerateCSR()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.ParseCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	signed, _, err := ca.SignClient(csr, id, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := SaveEnrollment(dir, Material{
		State: State{
			ControllerID: id.String(), Hostname: host, GatewayAddr: gateway, GatewayName: "gateway.local",
			NotAfter: signed.NotAfter,
		},
		Credential: "idl_agent_testcredential",
		CertPEM:    pki.PEMCertificate(signed),
		KeyPEM:     keyPEM,
		CAPEM:      ca.CertPEM,
	}); err != nil {
		t.Fatal(err)
	}
}
