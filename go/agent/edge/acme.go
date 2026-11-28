package edge

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
)

// Issuer obtains a public certificate. The private key stays on this machine.
type Issuer interface {
	Issue(ctx context.Context, hostname string, key crypto.Signer) (certPEM, keyPEM []byte, notAfter time.Time, err error)
}

// BackendHTTP publishes an HTTP-01 key authorization only for this controller.
// It does not listen. The control plane serves the challenge.
type BackendHTTP struct {
	Client   *Client
	Hostname string
	lastID   string
	ctx      context.Context
}

func (b *BackendHTTP) context() context.Context {
	if b.ctx != nil {
		return b.ctx
	}
	return context.Background()
}

var (
	http01Token = regexp.MustCompile(`^[A-Za-z0-9_-]{10,128}$`)
	http01Part  = regexp.MustCompile(`^[A-Za-z0-9_-]{20,128}$`)

	_ challenge.ProviderTimeout = (*BackendHTTP)(nil)
)

// Present posts hostname, token, and the raw key authorization. Any other
// name, or a token that is not an HTTP-01 token, is refused locally and is
// not sent.
func (b *BackendHTTP) Present(domain, token, keyAuth string) error {
	if !strings.EqualFold(strings.TrimSuffix(domain, "."), b.Hostname) {
		return errors.New("acme: domain is not this controller")
	}
	if !http01KeyAuth(token, keyAuth) {
		return errors.New("acme: challenge is invalid")
	}
	id, err := b.Client.PublishChallenge(b.context(), b.Hostname, token, keyAuth)
	if err != nil {
		return err
	}
	b.lastID = id
	return nil
}

func http01KeyAuth(token, keyAuth string) bool {
	if !http01Token.MatchString(token) {
		return false
	}
	rest, ok := strings.CutPrefix(keyAuth, token+".")
	return ok && http01Part.MatchString(rest)
}

// CleanUp removes the challenge this agent published. An empty id is a no-op.
func (b *BackendHTTP) CleanUp(domain, _, _ string) error {
	if b.lastID == "" {
		return nil
	}
	if !strings.EqualFold(strings.TrimSuffix(domain, "."), b.Hostname) {
		return errors.New("acme: domain is not this controller")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := b.Client.DeleteChallenge(ctx, b.lastID)
	b.lastID = ""
	return err
}

// Timeout is how long lego waits for the control plane to serve HTTP-01.
func (b *BackendHTTP) Timeout() (time.Duration, time.Duration) {
	return 90 * time.Second, 2 * time.Second
}

// LegoIssuer uses ACME HTTP-01. Staging and production directories are both
// ordinary CA URLs; tests pass a fake Issuer instead of calling a CA.
type LegoIssuer struct {
	Directory string
	Email     string
	StateDir  string
	HTTP      *BackendHTTP
}

type acmeUser struct {
	email string
	key   crypto.PrivateKey
	reg   *registration.Resource
}

func (u *acmeUser) GetEmail() string                        { return u.email }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.reg }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

// Issue obtains or renews the public certificate. On failure the caller keeps
// the previous files.
func (l LegoIssuer) Issue(ctx context.Context, hostname string, key crypto.Signer) (certOut, keyOut []byte, expiry time.Time, issueErr error) {
	hint := &issuerRetryHint{}
	defer func() {
		hint.mu.Lock()
		defer hint.mu.Unlock()
		if issueErr != nil && !hint.after.IsZero() {
			issueErr = &retryAfterError{err: issueErr, after: hint.after}
		}
	}()
	if l.Directory == "" || l.Email == "" {
		return nil, nil, time.Time{}, errors.New("acme: directory and email are required")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, time.Time{}, err
	}
	account, err := loadAccount(l.StateDir)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	user := &acmeUser{email: l.Email, key: account}
	if raw, err := os.ReadFile(filepath.Join(l.StateDir, fileACMEReg)); err == nil {
		var reg registration.Resource
		if json.Unmarshal(raw, &reg) == nil && reg.URI != "" {
			user.reg = &reg
		}
	}
	config := lego.NewConfig(user)
	config.HTTPClient = &http.Client{Timeout: 30 * time.Second, Transport: issueTransport{ctx: ctx, hint: hint}}
	config.CADirURL = l.Directory
	config.Certificate.KeyType = certcrypto.EC256
	client, err := lego.NewClient(config)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	if user.reg == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, nil, time.Time{}, err
		}
		user.reg = reg
		raw, err := json.Marshal(reg)
		if err != nil {
			return nil, nil, time.Time{}, err
		}
		if err := writeAtomic(filepath.Join(l.StateDir, fileACMEReg), raw, secretMode); err != nil {
			return nil, nil, time.Time{}, err
		}
	}
	if l.HTTP == nil {
		return nil, nil, time.Time{}, errors.New("acme: http publisher is required")
	}
	l.HTTP.Hostname = hostname
	l.HTTP.ctx = ctx
	if err := client.Challenge.SetHTTP01Provider(l.HTTP); err != nil {
		return nil, nil, time.Time{}, err
	}
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains:    []string{hostname},
		Bundle:     true,
		PrivateKey: key,
	})
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	leaf, err := firstCertificate(res.Certificate)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	keyPEM, err := marshalSigner(key)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	return res.Certificate, keyPEM, leaf.NotAfter, nil
}

func loadAccount(dir string) (crypto.Signer, error) {
	path := filepath.Join(dir, fileACMEKey)
	if raw, err := os.ReadFile(path); err == nil {
		key, err := parseECKey(raw)
		if err != nil {
			return nil, err
		}
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	raw, err := marshalKey(key)
	if err != nil {
		return nil, err
	}
	if err := writeAtomic(path, raw, secretMode); err != nil {
		return nil, err
	}
	return key, nil
}

func marshalSigner(key crypto.Signer) ([]byte, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		return marshalKey(k)
	default:
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	}
}

func firstCertificate(raw []byte) (*x509.Certificate, error) {
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, errors.New("acme: certificate")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		return x509.ParseCertificate(block.Bytes)
	}
}

// LoadPublic reads the on-disk user certificate, preferring the atomic bundle.
func LoadPublic(dir string) (*tls.Certificate, time.Time, error) {
	raw, err := os.ReadFile(filepath.Join(dir, filePublicPEM))
	if err != nil {
		return nil, time.Time{}, err
	}
	pair, err := tls.X509KeyPair(raw, raw)
	if err != nil {
		return nil, time.Time{}, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, time.Time{}, err
	}
	pair.Leaf = leaf
	return &pair, leaf.NotAfter, nil
}

// RenewPublic asks the issuer for a certificate and replaces files only after
// a complete response. A failure leaves the previous bundle untouched.
func RenewPublic(dir, hostname string, issuer Issuer) (*tls.Certificate, time.Time, error) {
	return RenewPublicContext(context.Background(), dir, hostname, issuer)
}

// RenewPublicContext preserves existing identity and propagates cancellation.
func RenewPublicContext(ctx context.Context, dir, hostname string, issuer Issuer) (*tls.Certificate, time.Time, error) {
	var key crypto.Signer
	if existing, _, err := LoadPublic(dir); err == nil {
		if signer, ok := existing.PrivateKey.(crypto.Signer); ok {
			key = signer
		}
	}
	if key == nil {
		fresh, _, err := persistentKey(filepath.Join(dir, filePublicKey))
		if err != nil {
			return nil, time.Time{}, err
		}
		key = fresh
	}
	certPEM, keyPEM, notAfter, err := issuer.Issue(ctx, hostname, key)
	if err != nil {
		return nil, time.Time{}, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, time.Time{}, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, time.Time{}, err
	}
	if err := leaf.VerifyHostname(hostname); err != nil {
		return nil, time.Time{}, err
	}
	if leaf.IsCA || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, time.Time{}, errors.New("acme: certificate validity")
	}
	notAfter = leaf.NotAfter
	if err := ctx.Err(); err != nil {
		return nil, time.Time{}, err
	}
	if err := SavePublic(dir, keyPEM, certPEM, notAfter); err != nil {
		return nil, time.Time{}, err
	}
	return LoadPublic(dir)
}

type issuerRetryHint struct {
	mu    sync.Mutex
	after time.Time
}
type issueTransport struct {
	ctx  context.Context
	hint *issuerRetryHint
}

func (t issueTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := http.DefaultTransport.RoundTrip(r.Clone(t.ctx))
	if err == nil && t.hint != nil && (res.StatusCode == 429 || res.StatusCode == 503) {
		at := retryAfter(res.Header.Get("Retry-After"), time.Now())
		if res.StatusCode == 429 && at.IsZero() {
			at = time.Now().Add(time.Hour)
		}
		t.hint.mu.Lock()
		if at.After(t.hint.after) {
			t.hint.after = at
		}
		t.hint.mu.Unlock()
	}
	return res, err
}
