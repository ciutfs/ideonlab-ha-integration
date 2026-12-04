package edge

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The plaintext HTTP payload is the nginx-terminated ingress path: the
// gateway forwards one request per stream after PROXY v2. These tests drive
// ServeConn with raw HTTP bytes (no TLS) and with a visitor RemoteAddr, the
// same shape the production tunnel stream has after the PROXY header.

type fakeAddr string

func (a fakeAddr) Network() string { return "tcp" }
func (a fakeAddr) String() string  { return string(a) }

type remoteConn struct {
	net.Conn
	remote string
}

func (c remoteConn) RemoteAddr() net.Addr { return fakeAddr(c.remote) }

func plainPipe(t *testing.T, p *Proxy, remote string) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = client.Close()
	})
	go p.ServeConn(ctx, remoteConn{Conn: server, remote: remote})
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	return client
}

func TestServeConnPlainHTTPProxiesVisitor(t *testing.T) {
	var gotXFF, gotHost, gotProto string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotXFF = r.Header.Get("X-Forwarded-For")
		gotHost = r.Host
		gotProto = r.Header.Get("X-Forwarded-Proto")
		_, _ = io.WriteString(w, "plain-ok")
	}))
	defer upstream.Close()
	target, err := parseUpstream(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	p := NewProxy(target, "home.example")
	p.SetRequireVisitorIP(true)
	conn := plainPipe(t, p, "203.0.113.9:51515")
	req := "GET /api/states HTTP/1.1\r\nHost: home.example\r\nX-Real-IP: 192.0.2.1\r\nX-Forwarded-For: 192.0.2.1\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(body) != "plain-ok" {
		t.Fatalf("status=%d body=%q", res.StatusCode, body)
	}
	if gotXFF != "203.0.113.9" {
		t.Fatalf("XFF=%q, want the PROXY visitor, not the header", gotXFF)
	}
	if gotHost != "home.example" || gotProto != "https" {
		t.Fatalf("host=%q proto=%q", gotHost, gotProto)
	}
}

func TestServeConnPlainHTTPRejectsWrongHost(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("wrong Host reached the upstream")
	}))
	defer upstream.Close()
	target, _ := parseUpstream(upstream.URL)
	p := NewProxy(target, "home.example")
	conn := plainPipe(t, p, "203.0.113.9:51515")
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("status=%d, want 421", res.StatusCode)
	}
}

func TestServeConnPlainHTTPRejectsLoopbackVisitorInProduction(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("loopback visitor reached the upstream")
	}))
	defer upstream.Close()
	target, _ := parseUpstream(upstream.URL)
	p := NewProxy(target, "home.example")
	p.SetRequireVisitorIP(true)
	conn := plainPipe(t, p, "127.0.0.1:40000")
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: home.example\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status=%d, want 400", res.StatusCode)
	}
}

func TestServeConnPlainHTTPWebSocket(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
		line, err := brw.ReadString('\n')
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, line)
	}))
	defer upstream.Close()
	target, _ := parseUpstream(upstream.URL)
	p := NewProxy(target, "home.example")
	p.SetRequireVisitorIP(true)
	conn := plainPipe(t, p, "203.0.113.9:51515")
	req := "GET /api/websocket HTTP/1.1\r\nHost: home.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "101") {
		t.Fatalf("status=%q err=%v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	if _, err := io.WriteString(conn, "ping\n"); err != nil {
		t.Fatal(err)
	}
	echo, err := br.ReadString('\n')
	if err != nil || echo != "ping\n" {
		t.Fatalf("echo=%q err=%v", echo, err)
	}
}

func TestServeConnPlainHTTPDoesNotNeedCertificate(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "no-cert-ok")
	}))
	defer upstream.Close()
	target, _ := parseUpstream(upstream.URL)
	p := NewProxy(target, "home.example")
	conn := plainPipe(t, p, "203.0.113.9:51515")
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: home.example\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(body) != "no-cert-ok" {
		t.Fatalf("status=%d body=%q", res.StatusCode, body)
	}
}