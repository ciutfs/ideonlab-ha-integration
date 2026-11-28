package edge

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ideonlab/connect/shared/pki"
)

// Exercise the actual outbound TCP hop, not the incoming RemoteAddr metadata.
// Only explicit user requests should reach HA, and an HTTP error must retain
// its status rather than being diagnosed as a proxy-trust failure.
func TestProxyLoopbackPeerAndHTTPErrorPassthrough(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		peer, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || peer != "127.0.0.1" {
			t.Errorf("immediate proxy peer = %q, err = %v", r.RemoteAddr, err)
		}
		if got := r.Header.Get("X-Forwarded-For"); got != "203.0.113.9" {
			t.Errorf("visitor address = %q", got)
		}
		status := http.StatusServiceUnavailable
		if r.URL.Path == "/bad-request" {
			status = http.StatusBadRequest
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "upstream response")
	}))
	defer upstream.Close()
	target, err := parseUpstream(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	p := NewProxy(target, "home.example")
	if calls.Load() != 0 {
		t.Fatal("proxy setup contacted HA")
	}
	for path, status := range map[string]int{"/": http.StatusServiceUnavailable, "/bad-request": http.StatusBadRequest} {
		req := httptest.NewRequest(http.MethodGet, "https://home.example"+path, nil)
		req.RemoteAddr = "203.0.113.9:51515"
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		if rec.Code != status || rec.Body.String() != "upstream response" {
			t.Fatalf("response changed: %d %q", rec.Code, rec.Body.String())
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("HA requests = %d, want only 2 user requests", calls.Load())
	}
}

func TestProxyStripsForwardedHeaders(t *testing.T) {
	var got http.Header
	var host string
	var method, body string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		host = r.Host
		method = r.Method
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc"})
		if r.URL.Path == "/oauth" {
			w.Header().Set("Location", "https://"+r.Host+"/auth/callback?code=1")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	target, err := parseUpstream(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	p := NewProxy(target, "home.example")
	req := httptest.NewRequest(http.MethodPost, "https://home.example/oauth", strings.NewReader("payload"))
	req.Host = "home.example"
	req.RemoteAddr = "203.0.113.9:51515"
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	req.Header.Set("X-Forwarded-Proto", "http")
	req.Header.Set("Forwarded", "for=127.0.0.1")
	req.Header.Set("X-Real-IP", "10.0.0.8")
	req.Header.Set("Cookie", "sid=incoming")
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status %d", rec.Code)
	}
	if got.Get("X-Forwarded-For") != "203.0.113.9" {
		t.Fatalf("xff %q", got.Get("X-Forwarded-For"))
	}
	if got.Get("X-Forwarded-Proto") != "https" || got.Get("X-Forwarded-Host") != "home.example" {
		t.Fatalf("forwarded proto/host %q %q", got.Get("X-Forwarded-Proto"), got.Get("X-Forwarded-Host"))
	}
	if got.Get("Forwarded") != "" || got.Get("X-Real-IP") != "" {
		t.Fatal("untrusted forwarding header survived")
	}
	if host != "home.example" || method != http.MethodPost || body != "payload" {
		t.Fatalf("upstream saw host %s method %s body %s", host, method, body)
	}
	if rec.Header().Get("Set-Cookie") == "" || rec.Header().Get("Location") != "https://home.example/auth/callback?code=1" {
		t.Fatalf("response headers %#v", rec.Header())
	}

	bad := httptest.NewRequest(http.MethodGet, "https://evil.example/", nil)
	bad.Host = "evil.example"
	bad.RemoteAddr = "203.0.113.9:1"
	rec = httptest.NewRecorder()
	before := host
	p.ServeHTTP(rec, bad)
	if rec.Code != http.StatusMisdirectedRequest || host != before {
		t.Fatalf("bad host status %d", rec.Code)
	}
	missing := httptest.NewRequest(http.MethodGet, "https://home.example/", nil)
	missing.Host = "home.example"
	missing.RemoteAddr = "0.0.0.0:1"
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, missing)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unspecified address status %d", rec.Code)
	}

	local := httptest.NewRequest(http.MethodGet, "https://home.example/", nil)
	local.Host = "home.example"
	local.RemoteAddr = "127.0.0.1:9"
	local.Header.Set("X-Forwarded-For", "203.0.113.9")
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, local)
	if rec.Code != http.StatusOK || got.Get("X-Forwarded-For") != "" {
		t.Fatalf("loopback status %d xff %q", rec.Code, got.Get("X-Forwarded-For"))
	}
	link := httptest.NewRequest(http.MethodGet, "https://home.example/status", nil)
	link.Host = "home.example"
	link.RemoteAddr = "169.254.169.254:9"
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, link)
	if got.Get("X-Forwarded-For") != "" || host != "home.example" {
		t.Fatalf("link-local was forwarded: %q host %s", got.Get("X-Forwarded-For"), host)
	}
}

// Production mode rejects requests whose authenticated client address is not a
// real visitor, so Home Assistant never sees a local request. Direct mode
// (default) keeps admitting the loopback hop with X-Forwarded-For stripped.
func TestProxyRequireVisitorIPMode(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	target, err := parseUpstream(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	p := NewProxy(target, "home.example")
	p.SetRequireVisitorIP(true)
	for _, remote := range []string{"127.0.0.1:9", "[::1]:9", "169.254.169.254:9", "[fe80::1]:9", "0.0.0.0:9"} {
		req := httptest.NewRequest(http.MethodGet, "https://home.example/", nil)
		req.Host = "home.example"
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("production mode admitted local client %q: %d", remote, rec.Code)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "https://home.example/", nil)
	req.Host = "home.example"
	req.RemoteAddr = "203.0.113.9:51515"
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("production mode rejected a real visitor: %d %q", rec.Code, rec.Body.String())
	}
}

func TestProxyHTTP2TLS13AndWebSocket(t *testing.T) {
	hold := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "hijack", http.StatusInternalServerError)
				return
			}
			conn, buf, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = buf.Flush()
			line, _ := buf.ReadString('\n')
			_, _ = buf.WriteString(line)
			_ = buf.Flush()
			return
		}
		if r.URL.Path == "/stream" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "one")
			w.(http.Flusher).Flush()
			<-hold
			_, _ = io.WriteString(w, "two")
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	target, err := parseUpstream(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.Generate(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.IssueServer([]string{"home.example"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	p := NewProxy(target, "home.example")
	p.SetCertificate(&pair)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.ServeConn(ctx, c)
		}
	}()
	defer ln.Close()
	pool := ca.Pool()
	client := func(min, max uint16, protos []string) *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				ServerName: "home.example", RootCAs: pool,
				MinVersion: min, MaxVersion: max, NextProtos: protos,
			},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
			},
		}}
	}
	res, err := client(tls.VersionTLS12, tls.VersionTLS12, nil).Get("https://home.example/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.TLS.Version != tls.VersionTLS12 || string(body) != "ok" {
		t.Fatalf("tls12 %+v %s", res.TLS.Version, body)
	}
	res, err = client(tls.VersionTLS13, tls.VersionTLS13, nil).Get("https://home.example/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.TLS.Version != tls.VersionTLS13 || res.Proto != "HTTP/2.0" {
		t.Fatalf("tls13 %x %s", res.TLS.Version, res.Proto)
	}

	streamClient := client(tls.VersionTLS12, tls.VersionTLS12, []string{"http/1.1"})
	streamClient.Timeout = 3 * time.Second
	streamRes, err := streamClient.Get("https://home.example/stream")
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if _, err := io.ReadFull(streamRes.Body, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "one" {
		t.Fatalf("stream %q", buf)
	}
	close(hold)
	rest, _ := io.ReadAll(streamRes.Body)
	streamRes.Body.Close()
	if string(rest) != "two" {
		t.Fatalf("rest %q", rest)
	}

	raw, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		ServerName: "home.example", RootCAs: pool, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(raw, "GET /ws HTTP/1.1\r\nHost: home.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	ws := bufio.NewReader(raw)
	status, err := ws.ReadString('\n')
	if err != nil || !strings.Contains(status, "101") {
		t.Fatalf("websocket status %q %v", status, err)
	}
	for {
		line, err := ws.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	if _, err := io.WriteString(raw, "hello\n"); err != nil {
		t.Fatal(err)
	}
	echo, err := ws.ReadString('\n')
	if err != nil || !strings.Contains(echo, "hello") {
		t.Fatalf("websocket echo %q %v", echo, err)
	}

	nextPEM, nextKey, err := ca.IssueServer([]string{"home.example"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	next, err := tls.X509KeyPair(nextPEM, nextKey)
	if err != nil {
		t.Fatal(err)
	}
	nextLeaf := parseLeaf(t, nextPEM)
	next.Leaf = nextLeaf
	p.SetCertificate(&next)
	res, err = client(tls.VersionTLS12, tls.VersionTLS12, nil).Get("https://home.example/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if !res.TLS.PeerCertificates[0].Equal(nextLeaf) {
		t.Fatal("certificate was not reloaded")
	}
}
