package ha

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ideonlab/connect/agent/edge"
)

func TestPanelShowsTheExactProxyAddress(t *testing.T) {
	agent, err := edge.New(edge.Config{
		StateDir: t.TempDir(), Upstream: "http://127.0.0.1:9", ManagementAddr: "127.0.0.1:0",
		Profile: "homeassistant", Panel: Panel(),
	})
	if err != nil {
		t.Fatal(err)
	}
	agent.ReplaceSnapshot(edge.Snapshot{
		Enrolled: true, URL: "https://example.secure.ha.ideonlab.ru", Tunnel: "connected",
		ProxyTrust: "not_checked", ProxySource: "172.17.0.2",
		ProxyDetail: "Home Assistant не доверяет адресу 172.17.0.2.",
	})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Ingress-Path", "/api/hassio_ingress/abc")
	rec := httptest.NewRecorder()
	agent.Handler().ServeHTTP(rec, req)
	page := rec.Body.String()
	if !strings.Contains(page, "172.17.0.2/32") || !strings.Contains(page, "trusted_proxies") {
		t.Fatal("trust instructions missing")
	}
	if !strings.Contains(page, `href="/api/hassio_ingress/abc/"`) {
		t.Fatal("ingress base missing")
	}
	if strings.Contains(page, "откройте файл .storage") || strings.Contains(page, "запишите .storage/http") {
		t.Fatal("storage file was offered as the setup method")
	}
	if !strings.Contains(page, "Открыть Home Assistant") || !strings.Contains(page, "подключено") {
		t.Fatal("status copy missing")
	}
}
