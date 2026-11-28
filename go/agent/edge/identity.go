package edge

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ideonlab/connect/shared/pki"
)

var errCredential = errors.New("edge: credential")

func filePath(dir, name string) string { return filepath.Join(dir, name) }

func certMatches(key *ecdsa.PrivateKey, certPEM []byte) error {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("edge: transport certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(key.Public()) {
		return errors.New("edge: transport certificate does not match the key")
	}
	return nil
}

// SaveCredential replaces the agent bearer token. The value is not logged.
func SaveCredential(dir, credential string) error {
	credential = strings.TrimSpace(credential)
	if !strings.HasPrefix(credential, "idl_agent_") || strings.ContainsAny(credential, "\r\n ") {
		return errCredential
	}
	if err := Prepare(dir); err != nil {
		return err
	}
	return writeAtomic(filePath(dir, fileCredential), []byte(credential), secretMode)
}

// SaveTransport commits one authoritative bundle. Legacy files are projections
// for upgrades; readers prefer transport.pem and never mix generations.
func SaveTransport(dir string, keyPEM, certPEM []byte, _ time.Time) error {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return err
	}
	if err := Prepare(dir); err != nil {
		return err
	}
	// Upgrade legacy installations BEFORE touching either projection. A crash
	// during their first rotation must still leave a matching authoritative pair.
	if _, err := os.Stat(filePath(dir, fileTransportPEM)); errors.Is(err, os.ErrNotExist) {
		oldCert, certErr := os.ReadFile(filePath(dir, fileCert))
		oldKey, keyErr := os.ReadFile(filePath(dir, fileKey))
		if certErr == nil && keyErr == nil {
			if _, err := tls.X509KeyPair(oldCert, oldKey); err == nil {
				if err := writeAtomic(filePath(dir, fileTransportPEM), append(append([]byte{}, oldKey...), oldCert...), secretMode); err != nil {
					return err
				}
			}
		}
	} else if err != nil {
		return err
	}
	if err := writeAtomic(filePath(dir, fileKey), keyPEM, secretMode); err != nil {
		return err
	}
	if err := writeAtomic(filePath(dir, fileCert), certPEM, certMode); err != nil {
		return err
	}
	bundle := append(append([]byte{}, keyPEM...), certPEM...)
	return writeAtomic(filePath(dir, fileTransportPEM), bundle, secretMode)
}

func loadTransportPair(dir string) (tls.Certificate, error) {
	raw, err := os.ReadFile(filePath(dir, fileTransportPEM))
	var pair tls.Certificate
	if err == nil {
		pair, err = tls.X509KeyPair(raw, raw)
	} else if errors.Is(err, os.ErrNotExist) {
		pair, err = tls.LoadX509KeyPair(filePath(dir, fileCert), filePath(dir, fileKey))
	}
	if err != nil {
		return tls.Certificate{}, err
	}
	pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
	return pair, err
}

// RotateCredential asks the control plane for a new bearer token and stores
// it. The previous token is no longer accepted. The new token is not returned
// to the caller.
func RotateCredential(ctx context.Context, dir, apiURL string) error {
	current, err := ReadCredential(dir)
	if err != nil {
		return err
	}
	client := &Client{Base: apiURL, Credential: func() string { return current }}
	next, err := client.Rotate(ctx)
	if err != nil {
		return err
	}
	return SaveCredential(dir, next)
}

func (a *Agent) renewTransport(ctx context.Context) {
	a.transportMu.Lock()
	defer a.transportMu.Unlock()
	if ctx.Err() != nil || Disabled(a.cfg.StateDir) || !Enrolled(a.cfg.StateDir) || a.client == nil || a.client.Base == "" || a.readCredential() == "" {
		return
	}
	pair, err := loadTransportPair(a.cfg.StateDir)
	if err != nil {
		return
	}
	_, pendingErr := os.Stat(filePath(a.cfg.StateDir, filePendingKey))
	if pendingErr == nil {
		raw, err := os.ReadFile(filePath(a.cfg.StateDir, filePendingKey))
		if err != nil {
			return
		}
		pending, err := parseECKey(raw)
		if err != nil {
			return
		}
		if pending.PublicKey.Equal(pair.Leaf.PublicKey) {
			// Recover a crash after bundle commit but before pending cleanup.
			if err := os.Remove(filePath(a.cfg.StateDir, filePendingKey)); err != nil {
				return
			}
			_ = os.Remove(filePath(a.cfg.StateDir, fileTransportRetry))
			pendingErr = os.ErrNotExist
		}
	} else if !errors.Is(pendingErr, os.ErrNotExist) {
		return
	}
	if errors.Is(pendingErr, os.ErrNotExist) && time.Now().Before(renewalDue(pair.Leaf.NotBefore, pair.Leaf.NotAfter, 48*time.Hour, pair.Leaf.Raw)) {
		return
	}
	ready, err := reserveRenewal(a.cfg.StateDir, fileTransportRetry, time.Now(), time.Minute)
	if err != nil || !ready {
		return
	}
	// Persist before the request. Retry the SAME SPKI after lost responses or
	// process death; never fall back to an old enrollment token.
	key, keyPEM, err := persistentKey(filePath(a.cfg.StateDir, filePendingKey))
	if err != nil {
		return
	}
	csr, err := csrFromKey(key)
	if err != nil {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	pemCert, until, err := a.client.RenewTransport(cctx, string(csr))
	if err != nil {
		var api *apiError
		if errors.As(err, &api) {
			_ = deferRenewal(a.cfg.StateDir, fileTransportRetry, api.RetryAfter)
		}
		a.recordRenewal("transport", false, "transport_renew")
		a.note("transport_renew", "Не удалось продлить клиентский сертификат. Агент повторит попытку с сохранённым ключом.")
		return
	}
	if err := a.validateTransport(key, []byte(pemCert), until); err != nil {
		a.recordRenewal("transport", false, "transport_renew")
		a.note("transport_renew", "Ответ перевыпуска клиентского сертификата не прошёл проверку.")
		return
	}
	if err := SaveTransport(a.cfg.StateDir, keyPEM, []byte(pemCert), until); err != nil {
		a.recordRenewal("transport", false, "transport_renew")
		a.log.Info("transport renewal was not stored", "code", "cert_renew")
		return
	}
	_ = os.Remove(filePath(a.cfg.StateDir, filePendingKey))
	_ = os.Remove(filePath(a.cfg.StateDir, fileTransportRetry))
	_ = a.reload()
	a.recordRenewal("transport", true, "")
	a.update(func(s *Snapshot) {
		if s.LastErrorCode == "transport_renew" {
			s.LastErrorCode = ""
			s.LastError = ""
		}
	})
	// Only now retire the local connection. The API leaves a short overlap,
	// so issuance, retries and disk writes never disconnect the working tunnel.
	a.closeSession()
	a.wakeUp()
}

func persistentKey(path string) (*ecdsa.PrivateKey, []byte, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		key, err := parseECKey(raw)
		return key, raw, err
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	key, raw, err := newTransportKey()
	if err != nil {
		return nil, nil, err
	}
	if err := writeAtomic(path, raw, secretMode); err != nil {
		return nil, nil, err
	}
	return key, raw, nil
}

func (a *Agent) validateTransport(key *ecdsa.PrivateKey, raw []byte, until time.Time) error {
	if err := certMatches(key, raw); err != nil {
		return err
	}
	leaf, err := firstCertificate(raw)
	if err != nil {
		return err
	}
	a.mu.Lock()
	id := a.state.ControllerID
	a.mu.Unlock()
	controller, err := pki.ControllerID(leaf)
	if err != nil || controller.String() != id || !until.Equal(leaf.NotAfter) {
		return errors.New("edge: transport identity or expiry mismatch")
	}
	ca, err := os.ReadFile(filePath(a.cfg.StateDir, fileCA))
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return errors.New("edge: transport CA")
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}
