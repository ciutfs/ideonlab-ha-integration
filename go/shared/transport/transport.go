// Package transport is the session boundary used by the local TLS proxy.
// The proxy accepts a stream and does not know whether it arrived over
// mTLS+Yamux or a future transport.
package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
)

// ErrMetadata means the gateway stream did not carry a valid PROXY header.
// The session itself is still usable.
var ErrMetadata = errors.New("transport: proxy metadata")

// Credentials are the materials of one dial. Private keys stay in Certificate.
type Credentials struct {
	GatewayAddr string
	ServerName  string
	RootCAs     *x509.CertPool
	Certificate tls.Certificate
}

// Session is one multiplexed tunnel. Accept yields user TLS streams.
type Session interface {
	Accept(ctx context.Context) (net.Conn, error)
	Close() error
}

// Dialer opens a tunnel. Yamux is the only implementation; the interface
// keeps the transport boundary explicit for callers and tests.
type Dialer interface {
	Dial(ctx context.Context, cred Credentials) (Session, error)
}
