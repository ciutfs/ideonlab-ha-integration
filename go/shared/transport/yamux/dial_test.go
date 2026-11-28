package yamux

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	hyamux "github.com/hashicorp/yamux"

	"github.com/ideonlab/connect/shared/protocol"
	"github.com/ideonlab/connect/shared/transport"
)

func TestDialRejectsUntrustedGateway(t *testing.T) {
	ca, caKey := newCA(t)
	serverCert := leaf(t, ca, caKey, "gateway.local")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
		NextProtos:   []string{protocol.ALPN},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool(ca),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()

	other, _ := newCA(t)
	client := leaf(t, ca, caKey, "")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = Dialer{}.Dial(ctx, transport.Credentials{
		GatewayAddr: ln.Addr().String(),
		ServerName:  "gateway.local",
		RootCAs:     pool(other),
		Certificate: client,
	})
	if err == nil {
		t.Fatal("untrusted gateway certificate was accepted")
	}
	if classifySkip(err) {
		t.Fatal("dial disabled certificate verification")
	}
}

func TestDialRejectsWrongALPN(t *testing.T) {
	ca, caKey := newCA(t)
	serverCert := leaf(t, ca, caKey, "gateway.local")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
		NextProtos:   []string{"http/1.1"},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool(ca),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = Dialer{}.Dial(ctx, transport.Credentials{
		GatewayAddr: ln.Addr().String(),
		ServerName:  "gateway.local",
		RootCAs:     pool(ca),
		Certificate: leaf(t, ca, caKey, ""),
	})
	if err == nil {
		t.Fatal("wrong ALPN was accepted")
	}
}

func TestTLSReadContinuesAfterExpiredDeadline(t *testing.T) {
	left, right := net.Pipe()
	server, err := hyamux.Server(left, protocol.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	client, err := hyamux.Client(right, protocol.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close(); _ = client.Close() })

	opened, err := server.Open()
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := client.Accept()
	if err != nil {
		t.Fatal(err)
	}
	ca, caKey := newCA(t)
	cert := leaf(t, ca, caKey, "home.example")
	tlsSrv := tls.Server(&deadlineConn{Conn: accepted}, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	})
	tlsCli := tls.Client(opened, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: "home.example",
		RootCAs:    pool(ca),
	})
	errc := make(chan error, 1)
	go func() { errc <- tlsCli.Handshake() }()
	if err := tlsSrv.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}

	// net/http sets a deadline in the past to unblock the background read
	// before it hijacks a connection. That must not poison the TLS conn.
	_ = tlsSrv.SetReadDeadline(time.Unix(1, 0))
	if _, err := tlsSrv.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected the expired deadline to fail the read")
	}
	_ = tlsSrv.SetReadDeadline(time.Time{})

	writeErr := make(chan error, 1)
	go func() {
		_, err := io.WriteString(tlsCli, "ping")
		writeErr <- err
	}()
	buf := make([]byte, 4)
	_ = tlsSrv.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(tlsSrv, buf); err != nil {
		t.Fatalf("tls read after deadline: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("payload %q", buf)
	}
}

func classifySkip(err error) bool {
	return err != nil && (contains(err.Error(), "InsecureSkipVerify") || contains(err.Error(), "skip"))
}

func contains(s, part string) bool {
	return len(s) >= len(part) && (s == part || len(part) == 0 || (len(s) > 0 && (indexOf(s, part) >= 0)))
}

func indexOf(s, part string) int {
	for i := 0; i+len(part) <= len(s); i++ {
		if s[i:i+len(part)] == part {
			return i
		}
	}
	return -1
}

func newCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func leaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, dns string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	tpl := &x509.Certificate{
		SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	if dns != "" {
		tpl.DNSNames = []string{dns}
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func pool(cert *x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(cert)
	return p
}
