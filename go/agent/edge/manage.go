package edge

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"net"
	"net/http"
	"strings"
)

func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /api/status", a.status)
	mux.HandleFunc("GET /logs", a.logs)
	mux.HandleFunc("GET /{$}", a.page)
	mux.HandleFunc("POST /enroll", a.enroll)
	mux.HandleFunc("POST /reconnect", a.reconnect)
	mux.HandleFunc("POST /disable", a.disable)
	mux.HandleFunc("POST /reset", a.reset)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !a.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (a *Agent) authorized(r *http.Request) bool {
	// Only a parseable ingress allow disables the token check, and only because
	// Run then installs the matching IP filter. An invalid value must never
	// open management without authentication.
	if allow := strings.TrimSpace(a.cfg.IngressAllow); allow != "" && net.ParseIP(allow) != nil {
		return true
	}
	if a.cfg.ManagementToken == "" {
		return true
	}
	if r.URL.Path == "/healthz" {
		return true
	}
	got := r.Header.Get("X-Management-Token")
	return subtle.ConstantTimeCompare([]byte(got), []byte(a.cfg.ManagementToken)) == 1
}

func (a *Agent) status(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	snap := a.snap
	a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	raw, _ := json.Marshal(snap)
	_, _ = w.Write(raw)
}

func (a *Agent) page(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, "")
}

func (a *Agent) logs(w http.ResponseWriter, r *http.Request) {
	a.renderLogs(w, r)
}

func (a *Agent) enroll(w http.ResponseWriter, r *http.Request) {
	if !csrfOK(w, r) {
		http.Error(w, "csrf", http.StatusForbidden)
		return
	}
	err := Enroll(r.Context(), a.cfg.StateDir, a.cfg.APIURL, r.FormValue("code"), a.cfg.GatewayName, a.client)
	if err != nil && !errors.Is(err, ErrAlreadyEnrolled) {
		a.ring.add("enrollment failed: " + safeCode(err))
		a.render(w, r, userMessage(err))
		return
	}
	_ = a.reload()
	a.wakeUp()
	seeOther(w, r)
}

func (a *Agent) reconnect(w http.ResponseWriter, r *http.Request) {
	if !csrfOK(w, r) {
		http.Error(w, "csrf", http.StatusForbidden)
		return
	}
	_ = SetDisabled(a.cfg.StateDir, false)
	a.closeSession()
	_ = a.reload()
	a.wakeUp()
	seeOther(w, r)
}

func (a *Agent) disable(w http.ResponseWriter, r *http.Request) {
	if !csrfOK(w, r) {
		http.Error(w, "csrf", http.StatusForbidden)
		return
	}
	_ = SetDisabled(a.cfg.StateDir, true)
	a.closeSession()
	_ = a.reload()
	a.wakeUp()
	seeOther(w, r)
}

func (a *Agent) reset(w http.ResponseWriter, r *http.Request) {
	if !csrfOK(w, r) {
		http.Error(w, "csrf", http.StatusForbidden)
		return
	}
	if r.FormValue("confirm") != "reset" {
		http.Error(w, "confirmation required", http.StatusBadRequest)
		return
	}
	// Do not let an in-flight issuance restore files after an explicit reset.
	a.renewMu.Lock()
	defer a.renewMu.Unlock()
	a.transportMu.Lock()
	defer a.transportMu.Unlock()
	a.closeSession()
	_ = Reset(a.cfg.StateDir)
	_ = a.reload()
	a.wakeUp()
	seeOther(w, r)
}

// ReplaceSnapshot sets the diagnostics shown by the management page.
func (a *Agent) ReplaceSnapshot(s Snapshot) {
	a.mu.Lock()
	a.snap = s
	a.mu.Unlock()
}

func (a *Agent) render(w http.ResponseWriter, r *http.Request, msg string) {
	a.mu.Lock()
	snap := a.snap
	a.mu.Unlock()
	data := view{
		Snap: snap, CSRF: issueCSRF(w, r), Error: msg, Cabinet: cabinetURL,
		Ingress: strings.Trim(r.Header.Get("X-Ingress-Path"), "/"),
		Intro:   a.cfg.Panel.Intro, OpenLabel: a.cfg.Panel.OpenLabel,
		TunnelLabel: tunnelLabel(snap), Base: ingressBase(r),
	}
	if a.cfg.Panel.RenderTrust != nil {
		data.TrustHTML = a.cfg.Panel.RenderTrust(TrustStatus{
			State: snap.ProxyTrust, IP: snap.ProxySource, Message: snap.ProxyDetail,
		})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pageTmpl.Execute(w, data); err != nil {
		a.ring.add("ui render failed")
	}
}

func (a *Agent) renderLogs(w http.ResponseWriter, r *http.Request) {
	data := view{CSRF: issueCSRF(w, r), Logs: a.ring.list(), ShowLogs: true, Cabinet: cabinetURL}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = pageTmpl.Execute(w, data)
}

type view struct {
	Snap        Snapshot
	CSRF        string
	Error       string
	Cabinet     string
	Logs        []string
	ShowLogs    bool
	Ingress     string
	Intro       string
	OpenLabel   string
	TunnelLabel string
	Base        string
	TrustHTML   template.HTML
}

func tunnelLabel(s Snapshot) string {
	if s.Disabled || s.Tunnel == "disabled" {
		return "отключено"
	}
	switch s.Tunnel {
	case "connected":
		return "подключено"
	case "connecting":
		return "подключение"
	case "reconnecting":
		return "переподключение"
	case "idle":
		return "ожидание"
	default:
		if s.Tunnel == "" {
			return "ожидание"
		}
		return s.Tunnel
	}
}

func ingressBase(r *http.Request) string {
	p := strings.TrimSpace(r.Header.Get("X-Ingress-Path"))
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

func issueCSRF(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie("csrf"); err == nil && len(c.Value) >= 32 {
		return c.Value
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	val := hex.EncodeToString(buf)
	http.SetCookie(w, &http.Cookie{
		Name: "csrf", Value: val, Path: cookiePath(r),
		HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 86400,
	})
	return val
}

func csrfOK(w http.ResponseWriter, r *http.Request) bool {
	c, err := r.Cookie("csrf")
	if err != nil || c.Value == "" {
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(r.FormValue("csrf"))) == 1
}

func cookiePath(r *http.Request) string {
	p := strings.TrimSpace(r.Header.Get("X-Ingress-Path"))
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

func seeOther(w http.ResponseWriter, r *http.Request) {
	base := strings.TrimRight(strings.TrimSpace(r.Header.Get("X-Ingress-Path")), "/")
	if base == "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if !strings.HasPrefix(base, "/") {
		base = "/" + base
	}
	http.Redirect(w, r, base+"/", http.StatusSeeOther)
}

func userMessage(err error) string {
	switch safeCode(err) {
	case "ENROLLMENT_EXPIRED", "ENROLLMENT_INVALID":
		return "Код не принят или его срок истёк."
	case "ENROLLMENT_MISMATCH":
		return "Код уже использован с другим ключом. Сбросьте контроллер и получите новый код."
	default:
		return "Не удалось подключить."
	}
}

func safeCode(err error) string {
	code := codeOf(err)
	if code == "" || strings.ContainsAny(code, "\r\n ") || len(code) > 64 {
		return ""
	}
	return code
}

type filterListener struct {
	net.Listener
	allow net.IP
}

func (l filterListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		host, _, err := net.SplitHostPort(c.RemoteAddr().String())
		ip := net.ParseIP(host)
		if err != nil || !sameIP(ip, l.allow) {
			_ = c.Close()
			continue
		}
		return c, nil
	}
}

func sameIP(a, b net.IP) bool {
	if a == nil || b == nil {
		return false
	}
	if a.Equal(b) {
		return true
	}
	a4, b4 := a.To4(), b.To4()
	return a4 != nil && b4 != nil && a4.Equal(b4)
}
