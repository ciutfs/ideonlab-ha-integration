package edge

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIngressUIUsesRelativeRoutesAndCSRF(t *testing.T) {
	dir := t.TempDir()
	agent, err := New(Config{
		StateDir: dir, Upstream: "http://127.0.0.1:9", ManagementAddr: "127.0.0.1:0",
		APIURL: "http://127.0.0.1:9",
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(agent.Handler())
	defer srv.Close()
	res, err := srv.Client().Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(body), `action="enroll"`) || strings.Contains(string(body), `action="/enroll"`) {
		t.Fatal("form is not relative")
	}
	csrf := csrfFrom(res, string(body))
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/enroll", strings.NewReader("code=idl_enroll_supersecret&csrf="+csrf))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Ingress-Path", "/api/hassio_ingress/abc")
	for _, c := range res.Cookies() {
		req.AddCookie(c)
	}
	noRedirect := *srv.Client()
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	post, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(post.Body)
	post.Body.Close()
	if post.StatusCode != http.StatusSeeOther && post.StatusCode != http.StatusOK {
		t.Fatalf("enroll status %d", post.StatusCode)
	}
	if strings.Contains(string(page), "supersecret") {
		t.Fatal("enrollment code was rendered")
	}
	logs, err := srv.Client().Get(srv.URL + "/logs")
	if err != nil {
		t.Fatal(err)
	}
	logBody, _ := io.ReadAll(logs.Body)
	logs.Body.Close()
	if strings.Contains(string(logBody), "supersecret") {
		t.Fatal("enrollment code was logged")
	}

	bare, err := http.NewRequest(http.MethodPost, srv.URL+"/reset", strings.NewReader("confirm=reset"))
	if err != nil {
		t.Fatal(err)
	}
	bare.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	denied, err := srv.Client().Do(bare)
	if err != nil {
		t.Fatal(err)
	}
	denied.Body.Close()
	if denied.StatusCode != http.StatusForbidden {
		t.Fatalf("csrf status %d", denied.StatusCode)
	}
	if strings.Contains(string(body), "trusted_proxies") || strings.Contains(string(body), "Home Assistant") {
		t.Fatal("generic page contains Home Assistant instructions")
	}
}

func TestPublicProxyDoesNotServeManagement(t *testing.T) {
	var path string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		_, _ = io.WriteString(w, "upstream")
	}))
	defer upstream.Close()
	target, err := parseUpstream(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	p := NewProxy(target, "home.example")
	req := httptest.NewRequest(http.MethodGet, "https://home.example/api/status", nil)
	req.Host = "home.example"
	req.RemoteAddr = "203.0.113.9:9"
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "upstream" || path != "/api/status" {
		t.Fatalf("status %d body %q path %s", rec.Code, rec.Body.String(), path)
	}
	if strings.Contains(rec.Body.String(), "Подключить") {
		t.Fatal("management page was served on the user proxy")
	}
}

func csrfFrom(res *http.Response, body string) string {
	for _, c := range res.Cookies() {
		if c.Name == "csrf" {
			return c.Value
		}
	}
	const needle = `name="csrf" value="`
	i := strings.Index(body, needle)
	if i < 0 {
		return ""
	}
	rest := body[i+len(needle):]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		return ""
	}
	return rest[:j]
}
