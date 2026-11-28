package edge

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type staticIssuer struct {
	err error
	n   int
}

func (s *staticIssuer) Issue(_ context.Context, hostname string, _ crypto.Signer) ([]byte, []byte, time.Time, error) {
	s.n++
	if s.err != nil {
		return nil, nil, time.Time{}, s.err
	}
	return devCertificate(hostname)
}

func TestRenewKeepsCertificateOnFailure(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM, notAfter, err := devCertificate("home.example")
	if err != nil {
		t.Fatal(err)
	}
	if err := SavePublic(dir, keyPEM, certPEM, notAfter); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, filePublicPEM))
	if err != nil {
		t.Fatal(err)
	}
	issuer := &staticIssuer{err: errors.New("acme down")}
	if _, _, err := RenewPublic(dir, "home.example", issuer); err == nil {
		t.Fatal("expected renewal error")
	}
	after, err := os.ReadFile(filepath.Join(dir, filePublicPEM))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("failed renewal replaced the certificate")
	}
	if _, err := os.Stat(filepath.Join(dir, filePublicPEM+".tmp")); !os.IsNotExist(err) {
		t.Fatal("temp file left behind")
	}
	issuer.err = nil
	if _, _, err := RenewPublic(dir, "home.example", issuer); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(filepath.Join(dir, filePublicPEM))
	if err != nil {
		t.Fatal(err)
	}
	if string(updated) == string(before) {
		t.Fatal("successful renewal did not replace the bundle")
	}
	mode(t, filepath.Join(dir, filePublicKey), 0o600)
	mode(t, filepath.Join(dir, filePublicPEM), 0o600)
}

func TestCancelledRenewalKeepsPublicIdentity(t *testing.T) {
	dir := t.TempDir()
	cert, key, until, err := devCertificate("home.example")
	if err != nil {
		t.Fatal(err)
	}
	if err := SavePublic(dir, key, cert, until); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, filePublicPEM))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	issuer := issuerFunc(func(ctx context.Context, _ string, _ crypto.Signer) ([]byte, []byte, time.Time, error) {
		return nil, nil, time.Time{}, ctx.Err()
	})
	if _, _, err := RenewPublicContext(ctx, dir, "home.example", issuer); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, filePublicPEM))
	if !bytes.Equal(before, after) {
		t.Fatal("cancelled renewal replaced identity")
	}
}

func TestHTTPChallengeStaysOnOwnHostname(t *testing.T) {
	host := "abcdabcdabcdabcdabcdabcdabcdabcd.secure.ha.ideonlab.ru"
	token := "0123456789abcdef"
	keyAuth := token + ".0123456789abcdefghij"
	sum := sha256.Sum256([]byte(keyAuth))
	digest := base64.RawURLEncoding.EncodeToString(sum[:])

	var n int
	var posted []byte
	var deleted string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if r.Header.Get("Authorization") != "Bearer idl_agent_test" {
			t.Errorf("auth %s", r.Header.Get("Authorization"))
		}
		if r.Method == http.MethodDelete {
			deleted = r.URL.Path
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			if len(bytes.TrimSpace(body)) != 0 {
				t.Errorf("delete body %q", body)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		posted = raw
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"11111111-1111-4111-8111-111111111111"}`))
	}))
	defer srv.Close()
	client := &Client{Base: srv.URL, Credential: func() string { return "idl_agent_test" }}
	provider := &BackendHTTP{Client: client, Hostname: host}
	if err := provider.Present("other.example", token, keyAuth); err == nil {
		t.Fatal("foreign domain was accepted")
	}
	if n != 0 {
		t.Fatal("foreign domain produced an HTTP request")
	}
	if err := provider.Present(host, "short", keyAuth); err == nil {
		t.Fatal("bad token was accepted")
	}
	if n != 0 {
		t.Fatal("bad token produced an HTTP request")
	}
	if err := provider.Present(host, token, token+".short"); err == nil {
		t.Fatal("bad key authorization was accepted")
	}
	if n != 0 {
		t.Fatal("bad key authorization produced an HTTP request")
	}
	if err := provider.Present(host+".", token, keyAuth); err != nil {
		t.Fatal(err)
	}
	want := `{"hostname":"` + host + `","token":"` + token + `","key_authorization":"` + keyAuth + `"}`
	if string(posted) != want {
		t.Fatalf("body %s", posted)
	}
	if bytes.Contains(posted, []byte(digest)) || bytes.Contains(posted, []byte("PRIVATE KEY")) {
		t.Fatal("published a digest or a private key")
	}
	if err := provider.CleanUp(host+".", token, keyAuth); err != nil {
		t.Fatal(err)
	}
	if deleted != "/api/v1/agent/acme/challenges/11111111-1111-4111-8111-111111111111" {
		t.Fatalf("delete %s", deleted)
	}
	if n != 2 {
		t.Fatalf("requests %d", n)
	}
	if err := provider.CleanUp(host, token, keyAuth); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatal("empty id produced an HTTP request")
	}
}
