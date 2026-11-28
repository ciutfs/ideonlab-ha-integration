package edge

import (
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"
)

func TestTelemetryPayload(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	agent, err := New(Config{
		StateDir: t.TempDir(), Upstream: up.URL, ManagementAddr: "127.0.0.1:0",
		Version: "0.2.2", IntegrationVersion: "0.2.2",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Before any renewal or disconnect the payload carries only identity.
	p := agent.telemetry()
	if p["agent_version"] != "0.2.2" || p["integration_version"] != "0.2.2" || p["arch"] != runtime.GOARCH {
		t.Fatalf("identity payload: %v", p)
	}
	if _, ok := p["last_renewal_kind"]; ok {
		t.Fatal("renewal reported before any attempt")
	}
	if _, ok := p["last_disconnect_reason"]; ok {
		t.Fatal("disconnect reported before any session")
	}

	transportExp := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	publicExp := time.Now().Add(60 * 24 * time.Hour).UTC().Truncate(time.Second)
	agent.mu.Lock()
	agent.state.NotAfter = transportExp
	agent.state.PublicNotAfter = publicExp
	agent.mu.Unlock()
	agent.recordRenewal("transport", false, "transport_renew")
	agent.recordDisconnect("timeout")

	p = agent.telemetry()
	if p["transport_not_after"] != transportExp.Format(time.RFC3339) {
		t.Fatalf("transport expiry: %v", p["transport_not_after"])
	}
	if p["public_not_after"] != publicExp.Format(time.RFC3339) {
		t.Fatalf("public expiry: %v", p["public_not_after"])
	}
	if p["last_renewal_kind"] != "transport" || p["last_renewal_ok"] != false || p["last_renewal_error"] != "transport_renew" {
		t.Fatalf("renewal payload: %v", p)
	}
	if p["last_disconnect_reason"] != "timeout" {
		t.Fatalf("disconnect payload: %v", p["last_disconnect_reason"])
	}

	// A successful renewal clears the error code.
	agent.recordRenewal("transport", true, "")
	p = agent.telemetry()
	if p["last_renewal_ok"] != true {
		t.Fatalf("renewal ok: %v", p["last_renewal_ok"])
	}
	if _, ok := p["last_renewal_error"]; ok {
		t.Fatal("error code not cleared after success")
	}
}

func TestTelemetryOmitsIntegrationVersionWhenGeneric(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	agent, err := New(Config{StateDir: t.TempDir(), Upstream: up.URL, ManagementAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := agent.telemetry()["integration_version"]; ok {
		t.Fatal("generic agent must not report an integration version")
	}
}