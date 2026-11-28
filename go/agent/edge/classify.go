package edge

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"

	"github.com/ideonlab/connect/shared/transport"
)

func classify(err error) string {
	if err == nil {
		return ""
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "dns"
	}
	if transport.IsTimeout(err) {
		return "timeout"
	}
	var host x509.HostnameError
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var verify *tls.CertificateVerificationError
	if errors.As(err, &host) || errors.As(err, &unknown) || errors.As(err, &invalid) || errors.As(err, &verify) {
		return "tls"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "alpn"):
		return "protocol"
	case strings.Contains(msg, "certificate required"), strings.Contains(msg, "bad certificate"):
		return "mtls"
	case strings.Contains(msg, "tls:"), strings.Contains(msg, "x509:"):
		return "tls"
	default:
		return "gateway"
	}
}
