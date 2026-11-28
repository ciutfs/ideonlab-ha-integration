package edge

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

const (
	filePublicRetry    = "public-renewal.json"
	fileTransportRetry = "transport-renewal.json"
)

// Persist the reservation BEFORE contacting a CA/API: a restart, timeout or
// lost response must not reset the attempt budget. These files contain no keys.
type renewalRetry struct {
	After    time.Time `json:"after"`
	Failures uint      `json:"failures"`
}

func reserveRenewal(dir, name string, now time.Time, minimum time.Duration) (bool, error) {
	var retry renewalRetry
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err == nil {
		if err := json.Unmarshal(raw, &retry); err != nil {
			return false, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if now.Before(retry.After) {
		return false, nil
	}
	delay := min(minimum<<min(retry.Failures, 8), 6*time.Hour)
	// Positive jitter never shortens a backoff or a server's Retry-After.
	delay += time.Duration(rand.Int64N(int64(delay/4) + 1))
	retry.After = now.Add(delay)
	retry.Failures = min(retry.Failures+1, 16)
	return true, saveRetry(dir, name, retry)
}

func saveRetry(dir, name string, retry renewalRetry) error {
	raw, err := json.Marshal(retry)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, name), raw, secretMode)
}

func deferRenewal(dir, name string, until time.Time) error {
	if until.IsZero() {
		return nil
	}
	var retry renewalRetry
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &retry); err != nil {
		return err
	}
	if until.After(retry.After) {
		retry.After = until
		return saveRetry(dir, name, retry)
	}
	return nil
}

type retryAfterError struct {
	err   error
	after time.Time
}

func (e *retryAfterError) Error() string { return "certificate service requested backoff" }
func (e *retryAfterError) Unwrap() error { return e.err }

func retryAfter(header string, now time.Time) time.Time {
	if seconds, err := strconv.ParseInt(header, 10, 32); err == nil && seconds > 0 {
		return now.Add(time.Duration(seconds) * time.Second)
	}
	if at, err := http.ParseTime(header); err == nil && at.After(now) {
		return at
	}
	return time.Time{}
}

// Stable per-certificate jitter survives restarts. Short-lived certificates
// renew at roughly 2/3 of their lifetime instead of being reissued every tick.
func renewalDue(notBefore, notAfter time.Time, maximum time.Duration, identity []byte) time.Time {
	window := min(maximum, notAfter.Sub(notBefore)/3)
	if window <= 0 {
		return notBefore
	}
	sum := sha256.Sum256(identity)
	jitter := time.Duration(binary.BigEndian.Uint64(sum[:8]) % uint64(window/10+1))
	return notAfter.Add(-window - jitter)
}

func (a *Agent) renewPublic(ctx context.Context) {
	a.renewMu.Lock()
	defer a.renewMu.Unlock()
	if ctx.Err() != nil || Disabled(a.cfg.StateDir) || !Enrolled(a.cfg.StateDir) {
		return
	}
	a.reloadPublic()
	if a.cfg.Issuer == nil {
		return
	}
	a.mu.Lock()
	host := a.state.Hostname
	a.mu.Unlock()
	if host == "" {
		return
	}
	now := time.Now()
	if pair, _, err := LoadPublic(a.cfg.StateDir); err == nil && pair.Leaf.VerifyHostname(host) == nil && now.Before(renewalDue(pair.Leaf.NotBefore, pair.Leaf.NotAfter, 30*24*time.Hour, pair.Leaf.Raw)) {
		return
	}
	ready, err := reserveRenewal(a.cfg.StateDir, filePublicRetry, now, 5*time.Minute)
	if err != nil || !ready {
		return
	}
	issueCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cert, notAfter, err := RenewPublicContext(issueCtx, a.cfg.StateDir, host, a.cfg.Issuer)
	if err != nil {
		var hint *retryAfterError
		if errors.As(err, &hint) {
			_ = deferRenewal(a.cfg.StateDir, filePublicRetry, hint.after)
		}
		a.recordRenewal("public", false, "cert_renew")
		a.note("cert_renew", "Не удалось получить сертификат. Агент повторит попытку автоматически.")
		a.reloadPublic()
		return
	}
	_ = os.Remove(filepath.Join(a.cfg.StateDir, filePublicRetry))
	a.proxy.SetCertificate(cert)
	a.recordRenewal("public", true, "")
	a.update(func(s *Snapshot) {
		s.CertificateExpires = &notAfter
		s.CertificateState = certState(notAfter)
		if s.LastErrorCode == "cert_renew" {
			s.LastErrorCode = ""
			s.LastError = ""
		}
	})
}
