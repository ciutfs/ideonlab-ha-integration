package edge

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ideonlab/connect/shared/pki"
)

func seedClientLifecycle(t *testing.T, dir string, expires time.Time) (*pki.CA, uuid.UUID) {
	t.Helper()
	ca, err := pki.Generate(365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, keyPEM, err := newTransportKey()
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, _ := csrFromKey(key)
	csr, _ := pki.ParseCSR(csrPEM)
	id := uuid.New()
	cert, _, err := ca.SignClient(csr, id, 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert.NotBefore = time.Now().Add(-7 * 24 * time.Hour)
	cert.NotAfter = expires
	der, err := x509.CreateCertificate(rand.Reader, cert, ca.Cert, key.Public(), ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	err = SaveEnrollment(dir, Material{State: State{ControllerID: id.String(), Hostname: "mine.example", GatewayAddr: "127.0.0.1:9", GatewayName: "gateway.local", NotAfter: cert.NotAfter}, Credential: "idl_agent_testcredential", KeyPEM: keyPEM, CertPEM: pki.PEMCertificate(cert), CAPEM: ca.CertPEM})
	if err != nil {
		t.Fatal(err)
	}
	return ca, id
}

func TestPublicBackoffAndRetryAfterSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	seedTransport(t, dir, "127.0.0.1:9", "mine.example")
	var calls atomic.Int32
	until := time.Now().Add(24 * time.Hour).UTC()
	issuer := issuerFunc(func(context.Context, string, crypto.Signer) ([]byte, []byte, time.Time, error) {
		calls.Add(1)
		return nil, nil, time.Time{}, &retryAfterError{err: errors.New("rate limit"), after: until}
	})
	cfg := Config{StateDir: dir, Upstream: "http://127.0.0.1:9", Issuer: issuer}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); a.renew(context.Background()) }()
	}
	wg.Wait()
	b, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b.renew(context.Background())
	if calls.Load() != 1 {
		t.Fatalf("CA calls = %d", calls.Load())
	}
	raw, _ := os.ReadFile(filepath.Join(dir, filePublicRetry))
	var retry renewalRetry
	if err := json.Unmarshal(raw, &retry); err != nil {
		t.Fatal(err)
	}
	if retry.After.Before(until) {
		t.Fatal("CA Retry-After shortened")
	}
	keyBefore, _ := os.ReadFile(filepath.Join(dir, filePublicKey))
	if len(keyBefore) == 0 {
		t.Fatal("initial TLS key not staged")
	}
	if _, _, err := persistentKey(filepath.Join(dir, filePublicKey)); err != nil {
		t.Fatal(err)
	}
	keyAfter, _ := os.ReadFile(filepath.Join(dir, filePublicKey))
	if !bytes.Equal(keyBefore, keyAfter) {
		t.Fatal("initial TLS key changed on retry")
	}
}

func TestRenewalWindowsAndHTTPRetryAfter(t *testing.T) {
	now := time.Now().UTC()
	end := now.Add(90 * 24 * time.Hour)
	due := renewalDue(now, end, 30*24*time.Hour, []byte("identity"))
	if due.Before(end.Add(-33*24*time.Hour)) || due.After(end.Add(-30*24*time.Hour)) {
		t.Fatal(due)
	}
	short := renewalDue(now, now.Add(time.Hour), 30*24*time.Hour, []byte("identity"))
	if short.Before(now.Add(38*time.Minute)) || short.After(now.Add(40*time.Minute)) {
		t.Fatal("short-lived cert renews too early", short)
	}
	if !due.Equal(renewalDue(now, end, 30*24*time.Hour, []byte("identity"))) {
		t.Fatal("schedule changed on restart")
	}
	if got := retryAfter("3600", now); !got.Equal(now.Add(time.Hour)) {
		t.Fatal(got)
	}
	date := now.Add(2 * time.Hour).Truncate(time.Second)
	if got := retryAfter(date.Format(http.TimeFormat), now); !got.Equal(date) {
		t.Fatal(got)
	}
	if !retryAfter("invalid", now).IsZero() {
		t.Fatal("invalid header accepted")
	}
}

type trackedSession struct {
	blockSession
	closed atomic.Int32
}

func (s *trackedSession) Close() error { s.closed.Add(1); return nil }

func TestTransportLostReplyReusesPendingKeyAfterRestart(t *testing.T) {
	dir := t.TempDir()
	ca, id := seedClientLifecycle(t, dir, time.Now().Add(-time.Hour))
	before, _, _ := Load(dir)
	oldBundle, _ := os.ReadFile(filepath.Join(dir, fileTransportPEM))
	var requests int
	var spki []byte
	var issued *x509.Certificate
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/certificates/renew" {
			w.WriteHeader(200)
			return
		}
		if r.Header.Get("Authorization") != "Bearer idl_agent_testcredential" {
			t.Error("missing independent bearer")
			w.WriteHeader(401)
			return
		}
		var body struct {
			CSR string `json:"csr_pem"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		csr, err := pki.ParseCSR([]byte(body.CSR))
		if err != nil {
			t.Error(err)
			return
		}
		got, _ := pki.SPKIHash(csr.PublicKey)
		requests++
		if requests == 1 {
			spki = got
			issued, _, err = ca.SignClient(csr, id, 7*24*time.Hour)
			if err != nil {
				t.Error(err)
			}
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		if !bytes.Equal(got, spki) {
			t.Error("pending key changed after lost response")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"certificate_pem": string(pki.PEMCertificate(issued)), "not_after": issued.NotAfter})
	}))
	defer srv.Close()
	cfg := Config{StateDir: dir, Upstream: "http://127.0.0.1:9", APIURL: srv.URL}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	old := &trackedSession{}
	a.session = old
	a.renewTransport(context.Background())
	a.extra.Wait()
	if old.closed.Load() != 0 {
		t.Fatal("lost response disconnected old session")
	}
	if _, err := os.Stat(filepath.Join(dir, filePendingKey)); err != nil {
		t.Fatal("pending key lost", err)
	}
	unchanged, _ := os.ReadFile(filepath.Join(dir, fileTransportPEM))
	if !bytes.Equal(oldBundle, unchanged) {
		t.Fatal("failed renewal changed bundle")
	}
	b, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b.renewTransport(context.Background())
	if requests != 1 {
		t.Fatal("restart bypassed durable backoff")
	}
	// Advance the persisted retry schedule, without sleeping in the test.
	if err := saveRetry(dir, fileTransportRetry, renewalRetry{}); err != nil {
		t.Fatal(err)
	}
	b.session = old
	b.renewTransport(context.Background())
	b.extra.Wait()
	if requests != 2 || old.closed.Load() != 1 {
		t.Fatalf("requests=%d, disconnects=%d", requests, old.closed.Load())
	}
	after, ok, err := Load(dir)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if after.ControllerID != before.ControllerID || after.Hostname != before.Hostname {
		t.Fatal("agent identity/domain changed")
	}
	pair, err := loadTransportPair(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !pair.Leaf.NotAfter.Equal(issued.NotAfter) {
		t.Fatal("bundle not committed")
	}
	if _, err := os.Stat(filepath.Join(dir, filePendingKey)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("pending key not cleared")
	}
	cred, _ := ReadCredential(dir)
	if cred != "idl_agent_testcredential" {
		t.Fatal("certificate renewal rotated recovery credential")
	}
}

func TestTransportBundleSurvivesInterruptedLegacyWrites(t *testing.T) {
	dir := t.TempDir()
	seedClientLifecycle(t, dir, time.Now().Add(time.Hour))
	before, err := loadTransportPair(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, other, _ := newTransportKey()
	if err := writeAtomic(filepath.Join(dir, fileKey), other, secretMode); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(filepath.Join(dir, fileCert), []byte("interrupted projection"), certMode); err != nil {
		t.Fatal(err)
	}
	after, err := loadTransportPair(dir)
	if err != nil || !bytes.Equal(before.Certificate[0], after.Certificate[0]) {
		t.Fatal("mixed transport generations", err)
	}
	if err := SaveTransport(dir, other, pki.PEMCertificate(before.Leaf), before.Leaf.NotAfter); err == nil {
		t.Fatal("mismatched key accepted")
	}
	mode(t, filepath.Join(dir, fileTransportPEM), secretMode)
}

func TestBlockedTransportDoesNotReenrollOrChangeIdentity(t *testing.T) {
	dir := t.TempDir()
	seedClientLifecycle(t, dir, time.Now().Add(-time.Hour))
	before, _ := os.ReadFile(filepath.Join(dir, fileTransportPEM))
	var renewals atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent/events" {
			w.WriteHeader(200)
			return
		}
		if r.URL.Path != "/api/v1/agent/certificates/renew" {
			t.Errorf("unexpected recovery path %s", r.URL.Path)
		}
		renewals.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	a, err := New(Config{StateDir: dir, Upstream: "http://127.0.0.1:9", APIURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	a.renewTransport(context.Background())
	a.renewTransport(context.Background())
	a.extra.Wait()
	after, _ := os.ReadFile(filepath.Join(dir, fileTransportPEM))
	if !bytes.Equal(before, after) || renewals.Load() != 1 {
		t.Fatal("blocked identity was replaced or retried without backoff")
	}
}

func TestPublicRenewalRejectsForeignHostnameWithoutReplacingBundle(t *testing.T) {
	dir := t.TempDir()
	old, key, until, err := devCertificate("mine.example")
	if err != nil {
		t.Fatal(err)
	}
	if err := SavePublic(dir, key, old, until); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, filePublicPEM))
	issuer := issuerFunc(func(context.Context, string, crypto.Signer) ([]byte, []byte, time.Time, error) {
		return devCertificate("other.example")
	})
	if _, _, err := RenewPublicContext(context.Background(), dir, "mine.example", issuer); err == nil {
		t.Fatal("wrong hostname accepted")
	}
	after, _ := os.ReadFile(filepath.Join(dir, filePublicPEM))
	if !bytes.Equal(before, after) {
		t.Fatal("valid certificate replaced")
	}
}

func TestACMETransportRecordsRateLimitAndCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "86400")
		w.WriteHeader(429)
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hint := &issuerRetryHint{}
	transport := issueTransport{ctx: ctx, hint: hint}
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	before := time.Now()
	res, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if hint.after.Before(before.Add(24 * time.Hour)) {
		t.Fatal("CA backoff lost")
	}
	cancel()
	if res, err := transport.RoundTrip(req); err == nil {
		res.Body.Close()
		t.Fatal("cancelled issuance continued")
	}
}

func TestTransportRejectsForeignIdentityAndUntrustedIssuer(t *testing.T) {
	for _, foreignIdentity := range []bool{false, true} {
		t.Run(map[bool]string{false: "untrusted-ca", true: "foreign-controller"}[foreignIdentity], func(t *testing.T) {
			dir := t.TempDir()
			ca, id := seedClientLifecycle(t, dir, time.Now().Add(-time.Hour))
			before, _ := os.ReadFile(filepath.Join(dir, fileTransportPEM))
			if foreignIdentity {
				id = uuid.New()
			} else {
				var err error
				ca, err = pki.Generate(365 * 24 * time.Hour)
				if err != nil {
					t.Fatal(err)
				}
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/agent/certificates/renew" {
					w.WriteHeader(200)
					return
				}
				var body struct {
					CSR string `json:"csr_pem"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				csr, err := pki.ParseCSR([]byte(body.CSR))
				if err != nil {
					t.Error(err)
					return
				}
				cert, _, err := ca.SignClient(csr, id, 7*24*time.Hour)
				if err != nil {
					t.Error(err)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"certificate_pem": string(pki.PEMCertificate(cert)), "not_after": cert.NotAfter})
			}))
			defer srv.Close()
			a, err := New(Config{StateDir: dir, Upstream: "http://127.0.0.1:9", APIURL: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			session := &trackedSession{}
			a.session = session
			a.renewTransport(context.Background())
			a.extra.Wait()
			after, _ := os.ReadFile(filepath.Join(dir, fileTransportPEM))
			if !bytes.Equal(before, after) || session.closed.Load() != 0 {
				t.Fatal("untrusted response changed active identity")
			}
		})
	}
}

func TestStateRejectsMismatchedControllerIdentity(t *testing.T) {
	dir := t.TempDir()
	seedClientLifecycle(t, dir, time.Now().Add(time.Hour))
	state, _, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	state.ControllerID = uuid.NewString()
	if err := writeState(dir, state); err != nil {
		t.Fatal(err)
	}
	if Enrolled(dir) {
		t.Fatal("mismatched controller and certificate were accepted")
	}
}
