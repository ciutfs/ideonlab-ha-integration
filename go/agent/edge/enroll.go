package edge

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// ErrAlreadyEnrolled means this state directory already has a tunnel identity.
var ErrAlreadyEnrolled = errors.New("edge: already enrolled")

// Enroll creates a local transport key, exchanges the one-time code for a
// client certificate, and deletes the code. The private key is not sent.
// A second call with the same code reuses the key so a lost response can be
// recovered. A different code starts a new key.
func Enroll(ctx context.Context, dir, apiURL, token, gatewayName string, httpClient *Client) error {
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return errors.New("edge: empty enrollment code")
	}
	if err := Prepare(dir); err != nil {
		return err
	}
	if Enrolled(dir) {
		_ = os.Remove(filepath.Join(dir, fileToken))
		return ErrAlreadyEnrolled
	}
	key, keyPEM, err := transportKey(dir, token)
	if err != nil {
		return err
	}
	csr, err := csrFromKey(key)
	if err != nil {
		return err
	}
	if strings.Contains(string(csr), "PRIVATE KEY") {
		return errors.New("edge: csr contains a private key")
	}
	client := httpClient
	if client == nil {
		client = &Client{Base: apiURL}
	} else if client.Base == "" {
		client.Base = apiURL
	}
	out, err := client.Enroll(ctx, token, string(csr))
	if err != nil {
		return err
	}
	if out.Hostname == "" || out.GatewayAddr == "" || out.CertPEM == "" || out.CAPEM == "" || out.Credential == "" {
		return errors.New("edge: incomplete enrollment response")
	}
	if err := parseCertPEM(out.CertPEM); err != nil {
		return err
	}
	name := gatewayName
	if name == "" {
		name = serverName(out.GatewayAddr, "tunnel.ha.ideonlab.ru")
	}
	return SaveEnrollment(dir, Material{
		State: State{
			ControllerID: out.ControllerID,
			Hostname:     out.Hostname,
			GatewayAddr:  out.GatewayAddr,
			GatewayName:  name,
			NotAfter:     out.NotAfter,
		},
		Credential: out.Credential,
		CertPEM:    []byte(out.CertPEM),
		KeyPEM:     keyPEM,
		CAPEM:      []byte(out.CAPEM),
	})
}

func transportKey(dir, token string) (*ecdsa.PrivateKey, []byte, error) {
	existing, readErr := readToken(dir)
	if readErr != nil || existing != token {
		key, pemBytes, err := newTransportKey()
		if err != nil {
			return nil, nil, err
		}
		if err := writeAtomic(filepath.Join(dir, fileKey), pemBytes, secretMode); err != nil {
			return nil, nil, err
		}
		if err := writeToken(dir, token); err != nil {
			return nil, nil, err
		}
		return key, pemBytes, nil
	}
	key, err := loadTransportKey(dir)
	if err != nil {
		key, pemBytes, genErr := newTransportKey()
		if genErr != nil {
			return nil, nil, genErr
		}
		if err := writeAtomic(filepath.Join(dir, fileKey), pemBytes, secretMode); err != nil {
			return nil, nil, err
		}
		return key, pemBytes, nil
	}
	pemBytes, err := marshalKey(key)
	if err != nil {
		return nil, nil, err
	}
	return key, pemBytes, nil
}

func serverName(addr, fallback string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if net.ParseIP(host) != nil {
		if fallback == "" {
			return "tunnel.ha.ideonlab.ru"
		}
		return fallback
	}
	return host
}

func parseCertPEM(text string) error {
	rest := []byte(text)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return errors.New("edge: enrollment certificate")
		}
		if block.Type == "PRIVATE KEY" || block.Type == "RSA PRIVATE KEY" || block.Type == "EC PRIVATE KEY" {
			return errors.New("edge: enrollment response contains a private key")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return err
		}
		return nil
	}
}
