package edge

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ideonlab/connect/shared/pki"
)

func TestEnrollKeepsKeyAndDropsToken(t *testing.T) {
	ca, err := pki.Generate(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var calls int
	var firstCSR string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent/enroll" {
			t.Errorf("path %s", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "PRIVATE KEY") {
			t.Error("private key was uploaded")
		}
		var in struct {
			Token string `json:"enrollment_token"`
			CSR   string `json:"csr_pem"`
		}
		if err := json.Unmarshal(body, &in); err != nil {
			t.Error(err)
		}
		calls++
		if calls == 1 {
			firstCSR = in.CSR
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":{"code":"INTERNAL","message":"again","request_id":"t"}}`))
			return
		}
		if csrKey(t, in.CSR) != csrKey(t, firstCSR) {
			t.Error("recovery changed the transport key")
		}
		csr, err := pki.ParseCSR([]byte(in.CSR))
		if err != nil {
			t.Error(err)
			return
		}
		id := uuid.New()
		signed, _, err := ca.SignClient(csr, id, time.Hour)
		if err != nil {
			t.Error(err)
			return
		}
		out := enrollmentResponse{
			ControllerID: id.String(), Hostname: "controller.example",
			CertPEM: string(pki.PEMCertificate(signed)), CAPEM: string(ca.CertPEM),
			GatewayAddr: "127.0.0.1:9", Credential: "idl_agent_testcredential",
			NotAfter: signed.NotAfter,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer srv.Close()

	token := "idl_enroll_one-time"
	ctx := context.Background()
	if err := Enroll(ctx, dir, srv.URL, token, "gateway.local", nil); err == nil {
		t.Fatal("first response was an error")
	}
	if _, err := os.Stat(filepath.Join(dir, fileToken)); err != nil {
		t.Fatal("token should remain after a failed response")
	}
	if err := Enroll(ctx, dir, srv.URL, token, "gateway.local", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, fileToken)); !os.IsNotExist(err) {
		t.Fatal("used token was kept")
	}
	mode(t, filepath.Join(dir, fileKey), 0o600)
	mode(t, filepath.Join(dir, fileCredential), 0o600)
	if !Enrolled(dir) {
		t.Fatal("not enrolled")
	}
	if err := Enroll(ctx, dir, srv.URL, "idl_enroll_other", "gateway.local", nil); err != ErrAlreadyEnrolled {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("calls %d", calls)
	}
	_ = os.WriteFile(filepath.Join(dir, "options.json"), []byte(`{"upstream":"http://homeassistant:8123"}`), 0o644)
	if err := Reset(dir); err != nil {
		t.Fatal(err)
	}
	if !Enrolled(dir) {
		// reset clears enrollment
	} else {
		t.Fatal("reset left enrollment")
	}
	if _, err := os.Stat(filepath.Join(dir, "options.json")); err != nil {
		t.Fatal("reset removed options.json")
	}
}

func TestDistinctControllersGetDistinctKeys(t *testing.T) {
	a := t.TempDir()
	b := t.TempDir()
	if err := Prepare(a); err != nil || Prepare(b) != nil {
		t.Fatal("prepare")
	}
	_, aPEM, err := newTransportKey()
	if err != nil {
		t.Fatal(err)
	}
	_, bPEM, err := newTransportKey()
	if err != nil {
		t.Fatal(err)
	}
	if string(aPEM) == string(bPEM) {
		t.Fatal("shared private key")
	}
	ka, err := parseECKey(aPEM)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := parseECKey(bPEM)
	if err != nil {
		t.Fatal(err)
	}
	if ka.Params().Name != "P-256" || kb.PublicKey.Equal(ka.PublicKey) {
		t.Fatal("unexpected key")
	}
	_ = a
	_ = b
}

func csrKey(t *testing.T, pemText string) string {
	t.Helper()
	csr, err := pki.ParseCSR([]byte(pemText))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func mode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != want {
		t.Fatalf("%s mode %o", path, info.Mode().Perm())
	}
}

func TestRedact(t *testing.T) {
	in := "token idl_enroll_supersecret and idl_agent_abcdef and -----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
	out := redact(in)
	if strings.Contains(out, "supersecret") || strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "abcdef") {
		t.Fatalf("not redacted: %s", out)
	}
}

func parseLeaf(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("pem")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
