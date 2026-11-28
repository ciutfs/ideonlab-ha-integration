package edge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ideonlab/connect/shared/pki"
)

func TestRotateCredentialReplacesTheBearer(t *testing.T) {
	dir := t.TempDir()
	seedTransport(t, dir, "127.0.0.1:9", "mine.example")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer idl_agent_testcredential" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"agent_credential": "idl_agent_rotatedcredential"})
	}))
	defer srv.Close()
	if err := RotateCredential(context.Background(), dir, srv.URL); err != nil {
		t.Fatal(err)
	}
	got, err := ReadCredential(dir)
	if err != nil || got != "idl_agent_rotatedcredential" {
		t.Fatalf("credential %q %v", got, err)
	}
	info, err := os.Stat(filepath.Join(dir, fileCredential))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(filepath.Join(dir, fileCredential))
	if string(raw) != "idl_agent_rotatedcredential" {
		t.Fatal("credential file was rewritten")
	}
}

func TestRenewTransportKeepsTheMatchingKey(t *testing.T) {
	dir := t.TempDir()
	ca, id := seedClientLifecycle(t, dir, time.Now().Add(-time.Hour))
	before, err := os.ReadFile(filepath.Join(dir, fileKey))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			CSR string `json:"csr_pem"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		csr, err := pki.ParseCSR([]byte(body.CSR))
		if err != nil {
			http.Error(w, "csr", http.StatusBadRequest)
			return
		}
		signed, _, err := ca.SignClient(csr, id, 7*24*time.Hour)
		if err != nil {
			http.Error(w, "sign", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"certificate_pem": string(pki.PEMCertificate(signed)),
			"not_after":       signed.NotAfter,
		})
	}))
	defer srv.Close()
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	agent, err := New(Config{StateDir: dir, Upstream: up.URL, ManagementAddr: "127.0.0.1:0", APIURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	agent.client.HTTP = srv.Client()
	agent.renewTransport(context.Background())
	after, err := os.ReadFile(filepath.Join(dir, fileKey))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) == string(before) {
		t.Fatal("transport key was not replaced")
	}
	key, err := loadTransportKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, fileCert))
	if err != nil {
		t.Fatal(err)
	}
	if err := certMatches(key, certPEM); err != nil {
		t.Fatal(err)
	}
	cred, err := ReadCredential(dir)
	if err != nil || cred != "idl_agent_testcredential" {
		t.Fatalf("credential changed: %q", cred)
	}
	next, _, err := Load(dir)
	if err != nil || !next.NotAfter.After(time.Now().Add(24*time.Hour)) {
		t.Fatalf("not after %v", next.NotAfter)
	}
}
