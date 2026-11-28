// Package pki is the transport CA. It signs agent client certificates and the
// gateway server certificate. Private keys of controllers are never accepted
// or stored. The CA private key stays in this process.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"time"

	"github.com/google/uuid"
)

const urnPrefix = "ideonlab:controller:"

// CA is the transport authority. Key is a signer and must not be persisted
// outside the configured file.
type CA struct {
	Cert    *x509.Certificate
	Key     crypto.Signer
	CertPEM []byte
}

// Generate creates a new ECDSA P-256 CA. ttl is the CA certificate lifetime.
func Generate(ttl time.Duration) (*CA, error) {
	if ttl <= 0 {
		ttl = 10 * 365 * 24 * time.Hour
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := serial()
	if err != nil {
		return nil, err
	}
	now := time.Now().Add(-time.Minute)
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "IdeonLab Connect Transport CA", Organization: []string{"IdeonLab"}},
		NotBefore:             now,
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key, CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

// Load reads a PEM certificate and an ECDSA or Ed25519 private key.
func Load(certPath, keyPath string) (*CA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("pki: ca certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := parseKey(keyPEM)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key, CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})}, nil
}

// Save writes the certificate and private key. The key file is created with 0600.
func (ca *CA) Save(certPath, keyPath string) error {
	if err := os.WriteFile(certPath, ca.CertPEM, 0o644); err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(ca.Key)
	if err != nil {
		return err
	}
	return os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

// SignClient signs a CSR for clientAuth. SANs inside the CSR are ignored.
// Identity is the URI SAN urn:ideonlab:controller:<uuid>.
func (ca *CA) SignClient(csr *x509.CertificateRequest, controllerID uuid.UUID, ttl time.Duration) (*x509.Certificate, []byte, error) {
	if err := validateCSR(csr); err != nil {
		return nil, nil, err
	}
	if controllerID == uuid.Nil {
		return nil, nil, errors.New("pki: controller id")
	}
	if ttl <= 0 {
		ttl = 7 * 24 * time.Hour
	}
	uri, err := url.Parse("urn:" + urnPrefix + controllerID.String())
	if err != nil {
		return nil, nil, err
	}
	return ca.sign(csr.PublicKey, &x509.Certificate{
		Subject:               pkix.Name{CommonName: controllerID.String()},
		URIs:                  []*url.URL{uri},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}, ttl)
}

// IssueServer creates a gateway key and a serverAuth certificate.
// The key never leaves the returned tls material. Callers that need the key
// on disk use SaveServer.
func (ca *CA) IssueServer(dnsNames []string, ttl time.Duration) (certPEM, keyPEM []byte, err error) {
	if len(dnsNames) == 0 {
		return nil, nil, errors.New("pki: dns name required")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: dnsNames[0]},
		DNSNames:              append([]string(nil), dnsNames...),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	cert, der, err := ca.sign(key.Public(), tpl, ttl)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	_ = cert
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

func (ca *CA) sign(pub any, tpl *x509.Certificate, ttl time.Duration) (*x509.Certificate, []byte, error) {
	if ttl <= 0 {
		ttl = 90 * 24 * time.Hour
	}
	serial, err := serial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().Add(-time.Minute)
	tpl.SerialNumber = serial
	tpl.NotBefore = now
	tpl.NotAfter = now.Add(ttl)
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, pub, ca.Key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return cert, der, nil
}

// ParseCSR parses a PEM CSR and rejects anything that contains a private key.
func ParseCSR(pemBytes []byte) (*x509.CertificateRequest, error) {
	if len(pemBytes) == 0 || len(pemBytes) > 16<<10 {
		return nil, errors.New("pki: csr size")
	}
	rest := pemBytes
	var csr *x509.CertificateRequest
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "PRIVATE KEY" || block.Type == "RSA PRIVATE KEY" || block.Type == "EC PRIVATE KEY" {
			return nil, errors.New("pki: private key rejected")
		}
		if block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST" {
			continue
		}
		parsed, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			return nil, err
		}
		csr = parsed
	}
	if csr == nil {
		return nil, errors.New("pki: csr missing")
	}
	if err := validateCSR(csr); err != nil {
		return nil, err
	}
	return csr, nil
}

func validateCSR(csr *x509.CertificateRequest) error {
	if err := csr.CheckSignature(); err != nil {
		return fmt.Errorf("pki: csr signature: %w", err)
	}
	return checkPublic(csr.PublicKey)
}

func checkPublic(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return errors.New("pki: unsupported curve")
		}
		return nil
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return errors.New("pki: ed25519")
		}
		return nil
	default:
		return errors.New("pki: unsupported public key")
	}
}

// ControllerID reads the single transport identity from a verified peer cert.
func ControllerID(cert *x509.Certificate) (uuid.UUID, error) {
	if cert == nil || cert.IsCA {
		return uuid.Nil, errors.New("pki: not a client certificate")
	}
	client, server := false, false
	for _, eku := range cert.ExtKeyUsage {
		switch eku {
		case x509.ExtKeyUsageClientAuth:
			client = true
		case x509.ExtKeyUsageServerAuth:
			server = true
		}
	}
	if !client || server {
		return uuid.Nil, errors.New("pki: client auth required")
	}
	var id uuid.UUID
	found := false
	for _, u := range cert.URIs {
		if u.Scheme != "urn" || len(u.Opaque) <= len(urnPrefix) || u.Opaque[:len(urnPrefix)] != urnPrefix {
			continue
		}
		parsed, err := uuid.Parse(u.Opaque[len(urnPrefix):])
		if err != nil {
			return uuid.Nil, err
		}
		if found && parsed != id {
			return uuid.Nil, errors.New("pki: multiple identities")
		}
		id = parsed
		found = true
	}
	if !found {
		return uuid.Nil, errors.New("pki: identity missing")
	}
	return id, nil
}

// SerialString is the canonical serial stored in PostgreSQL and checked by the gateway.
func SerialString(cert *x509.Certificate) string {
	if cert == nil || cert.SerialNumber == nil {
		return ""
	}
	return hex.EncodeToString(cert.SerialNumber.Bytes())
}

// SPKIHash is the SHA-256 of the PKIX public key. It identifies an enrollment retry.
func SPKIHash(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return sum[:], nil
}

// Fingerprint is the SHA-256 of the certificate DER.
func Fingerprint(cert *x509.Certificate) []byte {
	sum := sha256.Sum256(cert.Raw)
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

// PEMCertificate encodes a certificate.
func PEMCertificate(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

// Pool returns a CertPool containing the CA.
func (ca *CA) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	return pool
}

func serial() (*big.Int, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	buf[0] &= 0x7f
	if buf[0] == 0 {
		buf[0] = 1
	}
	return new(big.Int).SetBytes(buf), nil
}

func parseKey(pemBytes []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("pki: private key")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, errors.New("pki: private key")
		}
		return signer, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("pki: private key")
}

// GenerateCSR builds a P-256 CSR. Tests and the reference agent use it.
// The subject is empty on purpose: the CA assigns identity.
func GenerateCSR() (key *ecdsa.PrivateKey, csrPEM []byte, err error) {
	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		PublicKey: key.Public(),
	}, key)
	if err != nil {
		return nil, nil, err
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}
