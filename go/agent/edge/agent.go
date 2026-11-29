package edge

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"html/template"
	"log"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/ideonlab/connect/shared/observ"
	"github.com/ideonlab/connect/shared/protocol"
	"github.com/ideonlab/connect/shared/transport"
	"github.com/ideonlab/connect/shared/transport/yamux"
)

// Snapshot is the local diagnostics record. It is safe to show and to store.
type Snapshot struct {
	Enrolled           bool       `json:"enrolled"`
	Disabled           bool       `json:"disabled"`
	Tunnel             string     `json:"tunnel_state"`
	Upstream           string     `json:"upstream_state"`
	URL                string     `json:"url,omitempty"`
	Hostname           string     `json:"hostname,omitempty"`
	Version            string     `json:"agent_version"`
	CertificateExpires *time.Time `json:"certificate_expires_at,omitempty"`
	CertificateState   string     `json:"certificate_state"`
	ConnectedSince     *time.Time `json:"connected_since,omitempty"`
	LastConnected      *time.Time `json:"last_connected_at,omitempty"`
	ProxyTrust         string     `json:"proxy_trust,omitempty"`
	ProxySource        string     `json:"proxy_source,omitempty"`
	ProxyDetail        string     `json:"proxy_detail,omitempty"`
	LastErrorCode      string     `json:"last_error_code,omitempty"`
	LastError          string     `json:"last_error,omitempty"`
}

// Config is local. Nothing here is taken from a gateway stream.
type Config struct {
	StateDir        string
	APIURL          string
	Upstream        string
	ManagementAddr  string
	IngressAllow    string
	ManagementToken string
	GatewayName     string
	ACMEDirectory   string
	ACMEEmail       string
	DevTLS          bool
	// RequireVisitorIP enables the production proxy mode that rejects requests
	// whose authenticated client address is not a real visitor (loopback,
	// link-local). It mirrors the gateway's required-PROXY mode.
	RequireVisitorIP   bool
	Version            string
	IntegrationVersion string
	Profile            string
	Panel              Panel
	BackoffMin         time.Duration
	BackoffMax         time.Duration
	Dial               transport.Dialer
	Issuer             Issuer
	HTTP               *http.Client
}

// Panel is the local management copy. Home Assistant text stays outside the
// tunnel code and is supplied by the profile selected at startup.
type Panel struct {
	Intro       string
	OpenLabel   string
	RenderTrust func(TrustStatus) template.HTML
}

// TrustStatus is the result of a local upstream check. It is not a secret.
type TrustStatus struct {
	State   string
	IP      string
	Message string
}

// Agent is the home-side process: enrollment, tunnel, local TLS, and the
// management UI. The management listener is never attached to the tunnel.
type Agent struct {
	cfg      Config
	upstream *url.URL
	proxy    *Proxy
	client   *Client
	log      *slog.Logger
	ring     *ring

	mu         sync.Mutex
	state      State
	credential string
	session    transport.Session
	snap       Snapshot
	// lastStatus is the last persisted diagnostics JSON. update skips the
	// synchronous status write (fsync) when the snapshot is unchanged, so a
	// steady stream of user requests/heartbeats does not fsync per call.
	lastStatus []byte

	wake          chan struct{}
	maintenance   chan struct{}
	renewMu       sync.Mutex
	transportMu   sync.Mutex
	maxStreams    int
	maintainEvery time.Duration
	base          context.Context
	extra         sync.WaitGroup
	expiringNoted bool
	reconnects    atomic.Int64

	// Telemetry reported over the heartbeat. Guarded by mu. These are the
	// agent's own view of its certificates and tunnel; no user data.
	lastRenewalKind      string
	lastRenewalOK        bool
	lastRenewalAt        time.Time
	lastRenewalErr       string
	lastDisconnectReason string
	lastDisconnectAt     time.Time
}

// New validates local configuration. It does not dial.
func New(cfg Config) (*Agent, error) {
	if cfg.StateDir == "" {
		return nil, errors.New("edge: state directory is required")
	}
	if err := Prepare(cfg.StateDir); err != nil {
		return nil, err
	}
	if cfg.Upstream == "" {
		if cfg.Profile == "homeassistant" {
			cfg.Upstream = "http://" + protocol.LocalUpstream
		} else {
			return nil, errors.New("edge: upstream is required")
		}
	}
	if cfg.Panel.Intro == "" {
		cfg.Panel.Intro = "Персональный HTTPS-адрес локального сервиса. Порты роутера и ручные сертификаты не нужны."
	}
	if cfg.Panel.OpenLabel == "" {
		cfg.Panel.OpenLabel = "Открыть сервис"
	}
	upstream, err := parseUpstream(cfg.Upstream)
	if err != nil {
		return nil, err
	}
	if cfg.ManagementAddr == "" {
		cfg.ManagementAddr = "127.0.0.1:8099"
	}
	if err := managementAllowed(cfg.ManagementAddr, cfg.IngressAllow, cfg.ManagementToken); err != nil {
		return nil, err
	}
	if cfg.Version == "" {
		cfg.Version = Version
	}
	if cfg.GatewayName == "" {
		cfg.GatewayName = "tunnel.ha.ideonlab.ru"
	}
	if cfg.Dial == nil {
		cfg.Dial = yamux.Dialer{}
	}
	if cfg.BackoffMin <= 0 {
		cfg.BackoffMin = 500 * time.Millisecond
	}
	if cfg.BackoffMax <= 0 {
		cfg.BackoffMax = 30 * time.Second
	}
	ring := newRing(200)
	a := &Agent{
		cfg:           cfg,
		upstream:      upstream,
		proxy:         NewProxy(upstream, ""),
		ring:          ring,
		log:           slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})),
		wake:          make(chan struct{}, 1),
		maintenance:   make(chan struct{}, 1),
		maxStreams:    protocol.MaxStreamsPerController,
		maintainEvery: 30 * time.Second,
		snap:          Snapshot{Version: cfg.Version, Tunnel: "idle", Upstream: "unknown", ProxyTrust: "not_checked", CertificateState: "missing"},
	}
	a.proxy.Observe = func(status int, err error) {
		a.update(func(s *Snapshot) {
			s.Upstream = "ok"
			if err != nil || status >= 500 {
				s.Upstream = "down"
				s.LastErrorCode = "upstream"
				s.LastError = "Не удалось выполнить пользовательский запрос к локальному сервису."
			} else if s.LastErrorCode == "upstream" {
				s.LastErrorCode = ""
				s.LastError = ""
			}
		})
	}
	a.client = &Client{Base: cfg.APIURL, HTTP: cfg.HTTP, Credential: a.readCredential}
	a.proxy.SetRequireVisitorIP(cfg.RequireVisitorIP)
	if prev, err := ReadStatus(cfg.StateDir); err == nil {
		a.snap.LastConnected = prev.LastConnected
	}
	if err := a.reload(); err != nil {
		return nil, err
	}
	if a.cfg.Issuer == nil && cfg.ACMEDirectory != "" && cfg.ACMEEmail != "" {
		a.cfg.Issuer = LegoIssuer{
			Directory: cfg.ACMEDirectory,
			Email:     cfg.ACMEEmail,
			StateDir:  cfg.StateDir,
			HTTP:      &BackendHTTP{Client: a.client, Hostname: a.proxy.Hostname()},
		}
	}
	return a, nil
}

func parseUpstream(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("edge: upstream is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("edge: upstream must be http or https")
	}
	if u.Host == "" || u.User != nil {
		return nil, errors.New("edge: upstream host is invalid")
	}
	return u, nil
}

func managementAllowed(addr, allow, token string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("edge: management address is invalid")
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		return nil
	}
	allow = strings.TrimSpace(allow)
	// A non-empty but unparseable allow list would silently disable both the
	// IP filter and the token check. Fail closed instead of exposing management.
	if allow != "" && net.ParseIP(allow) == nil {
		return errors.New("edge: ingress allow must be a valid IP address")
	}
	if allow != "" || strings.TrimSpace(token) != "" {
		return nil
	}
	return errors.New("edge: management listener must be loopback, or restricted to the ingress address")
}

// Run serves the management UI and keeps the tunnel up until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	lock, err := LockState(a.cfg.StateDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	a.mu.Lock()
	a.base = ctx
	a.mu.Unlock()
	ln, err := net.Listen("tcp", a.cfg.ManagementAddr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(strings.TrimSpace(a.cfg.IngressAllow)); ip != nil {
		ln = filterListener{Listener: ln, allow: ip}
	}
	srv := &http.Server{
		Handler:           a.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(redactWriter{ring: a.ring}, "", 0),
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()

	var loops sync.WaitGroup
	loops.Add(2)
	go func() { defer loops.Done(); a.tunnel(ctx) }()
	go func() { defer loops.Done(); a.maintain(ctx) }()

	select {
	case <-ctx.Done():
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			stop()
			a.closeSession()
			loops.Wait()
			a.extra.Wait()
			return err
		}
	}
	a.closeSession()
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shut)
	loops.Wait()
	a.extra.Wait()
	return nil
}

func (a *Agent) tunnel(ctx context.Context) {
	attempt := 0
	for {
		if ctx.Err() != nil {
			return
		}
		if Disabled(a.cfg.StateDir) {
			a.update(func(s *Snapshot) {
				s.Disabled = true
				s.Tunnel = "disabled"
				s.ConnectedSince = nil
			})
			if !a.sleep(ctx, 0) {
				return
			}
			continue
		}
		if !Enrolled(a.cfg.StateDir) {
			a.update(func(s *Snapshot) {
				s.Enrolled = false
				s.Tunnel = "idle"
				s.LastErrorCode = "not_enrolled"
				s.LastError = "контроллер ещё не подключён"
				s.ConnectedSince = nil
			})
			if !a.sleep(ctx, 0) {
				return
			}
			continue
		}
		if err := a.reload(); err != nil {
			a.fail("gateway", "не удалось прочитать локальные учётные данные")
			if !a.sleep(ctx, a.backoff(attempt)) {
				return
			}
			attempt++
			continue
		}
		connID := uuid.NewString()
		a.mu.Lock()
		tunnelID := a.state.ControllerID
		gatewayAddr := a.state.GatewayAddr
		a.mu.Unlock()
		log := observ.FromContext(
			observ.WithTunnelID(observ.WithConnectionID(ctx, connID), tunnelID), a.log)
		a.update(func(s *Snapshot) { s.Tunnel = "connecting"; s.Disabled = false })
		sess, err := a.dial(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			reason := classify(err)
			log.Warn("tunnel dial failed",
				"reason", reason, "attempt", attempt+1,
				"gateway", gatewayAddr, "err", err)
			a.fail(reason, "нет соединения с gateway")
			if !a.sleep(ctx, a.backoff(attempt)) {
				return
			}
			attempt++
			continue
		}
		attempt = 0
		a.mu.Lock()
		a.session = sess
		a.mu.Unlock()
		connectedAt := time.Now().UTC()
		var bytesIn, bytesOut atomic.Int64
		a.update(func(s *Snapshot) {
			s.Tunnel = "connected"
			s.LastErrorCode = ""
			s.LastError = ""
			s.ConnectedSince = &connectedAt
			s.LastConnected = &connectedAt
		})
		log.Info("tunnel connected",
			"connected_at", connectedAt.Format(time.RFC3339Nano),
			"gateway", gatewayAddr,
			"reconnects", a.reconnects.Load(),
		)
		a.accept(ctx, sess, &bytesIn, &bytesOut)
		a.mu.Lock()
		if a.session == sess {
			a.session = nil
		}
		a.mu.Unlock()
		_ = sess.Close()
		if ctx.Err() != nil {
			a.recordDisconnect("graceful_shutdown")
			log.Info("tunnel closed",
				"reason", "graceful_shutdown",
				"connected_at", connectedAt.Format(time.RFC3339Nano),
				"disconnected_at", time.Now().UTC().Format(time.RFC3339Nano),
				"uptime_ms", time.Since(connectedAt).Milliseconds(),
				"bytes_in", bytesIn.Load(),
				"bytes_out", bytesOut.Load(),
			)
			return
		}
		reason := sessionLossReason(sess)
		a.recordDisconnect(reason)
		reconnects := a.reconnects.Add(1)
		log.Warn("tunnel disconnected",
			"reason", reason,
			"connected_at", connectedAt.Format(time.RFC3339Nano),
			"disconnected_at", time.Now().UTC().Format(time.RFC3339Nano),
			"uptime_ms", time.Since(connectedAt).Milliseconds(),
			"reconnects", reconnects,
			"bytes_in", bytesIn.Load(),
			"bytes_out", bytesOut.Load(),
		)
		a.failState(reason, "туннель закрыт, выполняется переподключение", true)
		if !a.sleep(ctx, a.backoff(0)) {
			return
		}
	}
}

// sessionLossReason classifies why an established tunnel ended, using the
// transport error recorded by the dialer. Without a recorder (test doubles)
// the generic tunnel_lost code is kept.
func sessionLossReason(sess transport.Session) string {
	if tr, ok := sess.(interface{ TransportErr() error }); ok {
		return transport.CloseReason(tr.TransportErr())
	}
	return "tunnel_lost"
}

func (a *Agent) accept(ctx context.Context, sess transport.Session, bytesIn, bytesOut *atomic.Int64) {
	sem := make(chan struct{}, a.maxStreams)
	var wg sync.WaitGroup
	defer func() {
		_ = sess.Close()
		wg.Wait()
	}()
	for {
		conn, err := sess.Accept(ctx)
		if err != nil {
			if errors.Is(err, transport.ErrMetadata) {
				a.note("proxy_metadata", "поток отклонён: некорректные PROXY metadata")
				continue
			}
			return
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			a.proxy.ServeConn(ctx, countConn{Conn: conn, in: bytesIn, out: bytesOut})
		}()
	}
}

// countConn accounts user traffic per tunnel session. in flows towards the
// local service, out towards the visitor.
type countConn struct {
	net.Conn
	in, out *atomic.Int64
}

func (c countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.in.Add(int64(n))
	}
	return n, err
}

func (c countConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.out.Add(int64(n))
	}
	return n, err
}

func (c countConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

func (a *Agent) dial(ctx context.Context) (transport.Session, error) {
	cred, err := a.credentials()
	if err != nil {
		return nil, err
	}
	return a.cfg.Dial.Dial(ctx, cred)
}

func (a *Agent) credentials() (transport.Credentials, error) {
	a.mu.Lock()
	dir := a.cfg.StateDir
	name := a.state.GatewayName
	addr := a.state.GatewayAddr
	if name == "" {
		name = a.cfg.GatewayName
	}
	a.mu.Unlock()
	pair, err := loadTransportPair(dir)
	if err != nil {
		return transport.Credentials{}, err
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, fileCA))
	if err != nil {
		return transport.Credentials{}, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return transport.Credentials{}, errors.New("edge: transport CA")
	}
	return transport.Credentials{
		GatewayAddr: addr,
		ServerName:  serverName(addr, name),
		RootCAs:     pool,
		Certificate: pair,
	}, nil
}

func (a *Agent) maintain(ctx context.Context) {
	a.heartbeat(ctx)
	a.renewTransport(ctx)
	a.renew(ctx)
	t := time.NewTicker(a.maintainEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.heartbeat(ctx)
			a.renewTransport(ctx)
			a.renew(ctx)
		case <-a.maintenance:
			a.heartbeat(ctx)
			a.renewTransport(ctx)
			a.renew(ctx)
		}
	}
}

func (a *Agent) heartbeat(ctx context.Context) {
	a.update(func(*Snapshot) {})
	a.refreshStatus()
	a.refreshCredential()
	if a.client.Base == "" || a.readCredential() == "" {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_ = a.client.Heartbeat(cctx, a.telemetry())
}

// telemetry builds the optional heartbeat payload from the agent's own state.
// It carries no user data, no Home Assistant content and no device list. An
// empty field is omitted so the server keeps the previous value.
func (a *Agent) telemetry() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := map[string]any{
		"agent_version": a.cfg.Version,
		"arch":          runtime.GOARCH,
	}
	if a.cfg.IntegrationVersion != "" {
		p["integration_version"] = a.cfg.IntegrationVersion
	}
	if !a.state.NotAfter.IsZero() {
		p["transport_not_after"] = a.state.NotAfter.UTC().Format(time.RFC3339)
	}
	if !a.state.PublicNotAfter.IsZero() {
		p["public_not_after"] = a.state.PublicNotAfter.UTC().Format(time.RFC3339)
	}
	if a.lastRenewalKind != "" {
		p["last_renewal_kind"] = a.lastRenewalKind
		p["last_renewal_ok"] = a.lastRenewalOK
		p["last_renewal_at"] = a.lastRenewalAt.UTC().Format(time.RFC3339)
		if a.lastRenewalErr != "" {
			p["last_renewal_error"] = a.lastRenewalErr
		}
	}
	if a.lastDisconnectReason != "" {
		p["last_disconnect_reason"] = a.lastDisconnectReason
		p["last_disconnect_at"] = a.lastDisconnectAt.UTC().Format(time.RFC3339)
	}
	return p
}

// recordRenewal remembers the outcome of the last certificate renewal attempt.
func (a *Agent) recordRenewal(kind string, ok bool, errCode string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastRenewalKind = kind
	a.lastRenewalOK = ok
	a.lastRenewalAt = time.Now().UTC()
	a.lastRenewalErr = errCode
}

// recordDisconnect remembers why the tunnel last went down.
func (a *Agent) recordDisconnect(reason string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastDisconnectReason = reason
	a.lastDisconnectAt = time.Now().UTC()
}

func (a *Agent) renew(ctx context.Context) {
	a.renewPublic(ctx)
}

func (a *Agent) reload() error {
	st, ok, err := Load(a.cfg.StateDir)
	if err != nil {
		return err
	}
	var cred string
	if ok {
		cred, _ = ReadCredential(a.cfg.StateDir)
	}
	a.mu.Lock()
	a.state = st
	a.credential = cred
	if a.state.GatewayName == "" {
		a.state.GatewayName = a.cfg.GatewayName
	}
	a.mu.Unlock()
	if st.Hostname != "" {
		a.proxy.SetHostname(st.Hostname)
	}
	a.reloadPublic()
	enrolled := Enrolled(a.cfg.StateDir)
	a.update(func(s *Snapshot) {
		s.Enrolled = enrolled
		s.Disabled = Disabled(a.cfg.StateDir)
		s.Hostname = st.Hostname
		s.Version = a.cfg.Version
		if st.Hostname != "" {
			s.URL = "https://" + st.Hostname
		}
	})
	return nil
}

func (a *Agent) reloadPublic() {
	if a.cfg.DevTLS {
		a.ensureDevCert()
	}
	cert, notAfter, err := LoadPublic(a.cfg.StateDir)
	if err != nil {
		a.update(func(s *Snapshot) { s.CertificateState = "missing"; s.CertificateExpires = nil })
		return
	}
	a.proxy.SetCertificate(cert)
	a.update(func(s *Snapshot) {
		s.CertificateExpires = &notAfter
		s.CertificateState = certState(notAfter)
	})
}

func (a *Agent) ensureDevCert() {
	if _, err := os.Stat(filepath.Join(a.cfg.StateDir, filePublicPEM)); err == nil {
		return
	}
	a.mu.Lock()
	host := a.state.Hostname
	a.mu.Unlock()
	if host == "" {
		return
	}
	certPEM, keyPEM, notAfter, err := devCertificate(host)
	if err != nil {
		return
	}
	_ = SavePublic(a.cfg.StateDir, keyPEM, certPEM, notAfter)
}

func certState(notAfter time.Time) string {
	if notAfter.IsZero() {
		return "missing"
	}
	if time.Now().After(notAfter) {
		return "expired"
	}
	if time.Until(notAfter) < 14*24*time.Hour {
		return "expiring"
	}
	return "valid"
}

func (a *Agent) markExpiring() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.expiringNoted {
		return false
	}
	a.expiringNoted = true
	return true
}

func (a *Agent) readCredential() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.credential
}

func (a *Agent) refreshCredential() {
	cred, err := ReadCredential(a.cfg.StateDir)
	if err != nil || cred == "" {
		return
	}
	a.mu.Lock()
	a.credential = cred
	a.mu.Unlock()
}

func (a *Agent) note(code, message string) {
	a.update(func(s *Snapshot) {
		s.LastErrorCode = code
		s.LastError = message
	})
}

func (a *Agent) fail(code, message string) {
	a.failState(code, message, code == "tunnel_lost")
}

func (a *Agent) failState(code, message string, reconnecting bool) {
	a.update(func(s *Snapshot) {
		s.Tunnel = "idle"
		if reconnecting {
			s.Tunnel = "reconnecting"
		}
		s.LastErrorCode = code
		s.LastError = message
		s.ConnectedSince = nil
	})
}

func (a *Agent) update(fn func(*Snapshot)) {
	a.mu.Lock()
	prevCode := a.snap.LastErrorCode
	prevTunnel := a.snap.Tunnel
	fn(&a.snap)
	snap := a.snap
	a.persistLocked(snap, false)
	a.mu.Unlock()
	a.emit(prevTunnel, prevCode, snap)
}

// refreshStatus rewrites the diagnostics snapshot even when it is unchanged.
// The Home Assistant integration treats status.json mtime as agent liveness,
// so the periodic maintenance tick must keep the file fresh; otherwise a
// steady connected tunnel looks like a dead agent after the snapshot age
// limit. Callers: heartbeat (every maintenance tick).
func (a *Agent) refreshStatus() {
	a.mu.Lock()
	a.persistLocked(a.snap, true)
	a.mu.Unlock()
}

// persistLocked writes the snapshot when it changed, or when force is set.
// Callers hold mu. WriteStatus does a synchronous fsync; doing it on every
// user request adds millisecond-scale latency per request and saturates disk
// I/O at fleet scale, so request-path updates skip unchanged snapshots. The
// snapshot is diagnostics only — credentials/certs are persisted separately.
func (a *Agent) persistLocked(snap Snapshot, force bool) {
	if a.base == nil {
		return
	}
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	if !force && bytes.Equal(raw, a.lastStatus) {
		return
	}
	if WriteStatus(a.cfg.StateDir, snap) == nil {
		a.lastStatus = raw
	}
}

func (a *Agent) emit(prevTunnel, prevCode string, snap Snapshot) {
	if a.base != nil && a.base.Err() != nil {
		return
	}
	if a.client == nil || a.client.Base == "" || a.readCredential() == "" {
		return
	}
	var kind, message string
	switch {
	case snap.Tunnel == "connected" && prevTunnel != "connected":
		kind, message = "agent.online", "agent_version="+a.cfg.Version+" tunnel_state=connected"
	case snap.CertificateState == "expiring" && a.markExpiring():
		kind = "agent.cert_expiring"
		message = "certificate_state=expiring"
		if snap.CertificateExpires != nil {
			message = "certificate_expires_at=" + snap.CertificateExpires.UTC().Format(time.RFC3339)
		}
	case snap.LastErrorCode != "" && snap.LastErrorCode != prevCode:
		kind = "agent.error"
		message = "code=" + snap.LastErrorCode
	default:
		return
	}
	if len(message) > 200 {
		message = message[:200]
	}
	a.extra.Add(1)
	go func() {
		defer a.extra.Done()
		parent := context.Background()
		if a.base != nil {
			parent = a.base
		}
		ctx, cancel := context.WithTimeout(parent, 5*time.Second)
		defer cancel()
		_ = a.client.Event(ctx, kind, message)
	}()
}

func (a *Agent) sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		select {
		case <-ctx.Done():
			return false
		case <-a.wake:
			return true
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-a.wake:
		return true
	case <-timer.C:
		return true
	}
}

func (a *Agent) backoff(attempt int) time.Duration {
	d := a.cfg.BackoffMin
	for i := 0; i < attempt; i++ {
		if d >= a.cfg.BackoffMax/2 {
			d = a.cfg.BackoffMax
			break
		}
		d *= 2
	}
	if d > a.cfg.BackoffMax {
		d = a.cfg.BackoffMax
	}
	span := d / 4
	if span <= 0 {
		return d
	}
	return d - span/2 + time.Duration(rand.Int64N(int64(span)+1))
}

func (a *Agent) wakeUp() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
	select {
	case a.maintenance <- struct{}{}:
	default:
	}
}

func (a *Agent) closeSession() {
	a.mu.Lock()
	sess := a.session
	a.session = nil
	a.mu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
}

// applyRemote updates the gateway address and hostname from the control plane.
// local_upstream in that response is ignored.
func (a *Agent) applyRemote(cfg remoteConfig) {
	a.mu.Lock()
	if cfg.GatewayAddr != "" {
		a.state.GatewayAddr = cfg.GatewayAddr
	}
	if cfg.Hostname != "" {
		a.state.Hostname = cfg.Hostname
	}
	st := a.state
	a.mu.Unlock()
	if cfg.Hostname != "" {
		a.proxy.SetHostname(cfg.Hostname)
	}
	if cfg.CAPEM != "" {
		_ = writeAtomic(filepath.Join(a.cfg.StateDir, fileCA), []byte(cfg.CAPEM), certMode)
	}
	_ = writeState(a.cfg.StateDir, st)
}
