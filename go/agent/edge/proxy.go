package edge

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Proxy is the local HTTPS endpoint. It terminates user TLS and forwards one
// configured HTTP upstream. The gateway cannot choose that upstream.
type Proxy struct {
	upstream *url.URL
	rp       *httputil.ReverseProxy
	tls      *tls.Config

	mu       sync.RWMutex
	hostname string
	cert     *tls.Certificate
	// requireVisitorIP is the production mode: a request whose authenticated
	// client address is not a real visitor (loopback, link-local, unspecified)
	// is rejected instead of being proxied to Home Assistant as a local user.
	// False keeps the explicit direct-connection mode for tests.
	requireVisitorIP bool
	// Observe reports only real user requests; it never initiates probes.
	Observe func(int, error)
}

// NewProxy builds the reverse proxy. upstream is a local URL, hostname is the
// only Host this endpoint will accept.
func NewProxy(upstream *url.URL, hostname string) *Proxy {
	p := &Proxy{upstream: upstream, hostname: hostname}
	p.tls = &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			p.mu.RLock()
			defer p.mu.RUnlock()
			if p.cert == nil {
				return nil, errors.New("edge: certificate is not ready")
			}
			return p.cert, nil
		},
	}
	p.rp = &httputil.ReverseProxy{
		FlushInterval: -1,
		Rewrite:       p.rewrite,
		ModifyResponse: func(r *http.Response) error {
			if p.Observe != nil {
				p.Observe(r.StatusCode, nil)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			if p.Observe != nil {
				p.Observe(http.StatusBadGateway, errors.New("upstream unavailable"))
			}
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
		},
		Transport: &http.Transport{
			Proxy: func(*http.Request) (*url.URL, error) { return nil, nil },
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			ResponseHeaderTimeout: 60 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
	return p
}

// SetHostname changes the single allowed public host.
func (p *Proxy) SetHostname(hostname string) {
	p.mu.Lock()
	p.hostname = hostname
	p.mu.Unlock()
}

// Hostname returns the allowed public host.
func (p *Proxy) Hostname() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.hostname
}

// SetCertificate swaps the user certificate. Existing tunnels stay up.
func (p *Proxy) SetCertificate(cert *tls.Certificate) {
	p.mu.Lock()
	p.cert = cert
	p.mu.Unlock()
}

// SetRequireVisitorIP enables the production mode that rejects requests whose
// authenticated client address is not a real visitor. It never affects the
// management UI, only the user-facing proxy.
func (p *Proxy) SetRequireVisitorIP(v bool) {
	p.mu.Lock()
	p.requireVisitorIP = v
	p.mu.Unlock()
}

func (p *Proxy) requiresVisitorIP() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.requireVisitorIP
}

// Upstream is the local target. It does not change when the control plane
// sends a different local_upstream.
func (p *Proxy) Upstream() string { return p.upstream.String() }

// ServeHTTP checks the host, drops untrusted forwarding headers, and proxies.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := stripHost(r.Host)
	if host == "" || !strings.EqualFold(host, p.Hostname()) {
		http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
		return
	}
	if _, ok := clientIP(r.RemoteAddr); !ok {
		http.Error(w, "proxy metadata required", http.StatusBadRequest)
		return
	}
	// Production mode: a loopback/link-local client is the machine in front of
	// the agent, not a visitor. Proxying it (even with X-Forwarded-For stripped)
	// would let Home Assistant see a local request, so reject it outright.
	if p.requiresVisitorIP() {
		if _, ok := forwardedClient(r.RemoteAddr); !ok {
			http.Error(w, "proxy metadata required", http.StatusBadRequest)
			return
		}
	}
	p.rp.ServeHTTP(w, r)
}

func (p *Proxy) rewrite(pr *httputil.ProxyRequest) {
	pr.SetURL(p.upstream)
	pr.Out.Host = pr.In.Host
	pr.SetXForwarded()
	host := stripHost(pr.In.Host)
	pr.Out.Header.Set("X-Forwarded-Proto", "https")
	pr.Out.Header.Set("X-Forwarded-Host", host)
	// The browser's forwarding headers were removed by Rewrite before this
	// function. Put back only the address the gateway authenticated. A
	// loopback address here is the local nginx hop, not the visitor, and
	// Home Assistant would treat it as a local user.
	if ip, ok := forwardedClient(pr.In.RemoteAddr); ok {
		pr.Out.Header.Set("X-Forwarded-For", ip)
	} else {
		pr.Out.Header.Del("X-Forwarded-For")
	}
	for _, name := range []string{"Forwarded", "X-Real-IP", "X-Forwarded-Server", "X-Forwarded-Port"} {
		pr.Out.Header.Del(name)
	}
}

// ServeConn serves one gateway stream, including WebSocket hijacking. The
// first byte after the PROXY header selects the payload: a TLS handshake
// record (0x16) is the legacy path where the agent terminates user TLS; any
// other byte is plaintext HTTP from the gateway's internal ingress behind a
// TLS-terminating Nginx. Both paths share the same Host check, visitor-address
// policy and upstream. The raw connection is closed when ctx is cancelled. A
// normal or hijacked request closes it itself.
func (p *Proxy) ServeConn(ctx context.Context, raw net.Conn) {
	br := bufio.NewReader(raw)
	_ = raw.SetReadDeadline(time.Now().Add(10 * time.Second))
	first, err := br.Peek(1)
	_ = raw.SetReadDeadline(time.Time{})
	if err != nil {
		_ = raw.Close()
		return
	}
	conn := peekConn{Conn: raw, r: br}
	if first[0] == 0x16 {
		p.serveTLS(ctx, conn)
		return
	}
	p.servePlainHTTP(ctx, conn)
}

func (p *Proxy) serveTLS(ctx context.Context, raw net.Conn) {
	tlsConn := tls.Server(raw, p.tls)
	p.serveHTTPConn(ctx, raw, tlsConn)
}

// servePlainHTTP serves the nginx-terminated ingress payload. The gateway
// sends one request per stream (Connection: close), except WebSocket
// upgrades, which hijack the stream like the TLS path.
func (p *Proxy) servePlainHTTP(ctx context.Context, raw net.Conn) {
	p.serveHTTPConn(ctx, raw, raw)
}

func (p *Proxy) serveHTTPConn(ctx context.Context, raw, served net.Conn) {
	ln := newOneShot(served)
	srv := &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          nil,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				_ = ln.Close()
			}
		},
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = raw.Close()
			_ = srv.Close()
		case <-done:
		}
	}()
	_ = srv.Serve(ln)
	close(done)
}

// peekConn preserves bytes buffered by the payload peek.
type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (c peekConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c peekConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

func clientIP(remote string) (string, bool) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return "", false
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		return "", false
	}
	return ip.String(), true
}

// forwardedClient is the visitor address safe to give the upstream.
// Loopback and link-local are not visitors: they are the machine in front
// of the agent, or a metadata address.
func forwardedClient(remote string) (string, bool) {
	raw, ok := clientIP(remote)
	if !ok {
		return "", false
	}
	ip := net.ParseIP(raw)
	if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return "", false
	}
	return ip.String(), true
}

func stripHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.TrimSuffix(host, ".")
}

type oneShot struct {
	c    net.Conn
	once sync.Once
	stop sync.Once
	done chan struct{}
}

func newOneShot(c net.Conn) *oneShot {
	return &oneShot{c: c, done: make(chan struct{})}
}

func (o *oneShot) Accept() (net.Conn, error) {
	var conn net.Conn
	o.once.Do(func() { conn = o.c })
	if conn != nil {
		return conn, nil
	}
	<-o.done
	return nil, net.ErrClosed
}

func (o *oneShot) Close() error {
	o.stop.Do(func() { close(o.done) })
	return nil
}

func (o *oneShot) Addr() net.Addr { return o.c.LocalAddr() }
