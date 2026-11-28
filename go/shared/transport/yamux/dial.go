// Package yamux is the mTLS + Yamux transport. The agent is the TLS client
// and the Yamux client. Gateway certificates are verified. There is no custom
// cryptography and no insecure skip.
package yamux

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"

	hyamux "github.com/hashicorp/yamux"

	"github.com/ideonlab/connect/shared/transport"
	"github.com/ideonlab/connect/shared/tunnelclient"
)

// Dialer implements transport.Dialer.
type Dialer struct{}

// Dial performs TCP, verifies the gateway, checks ALPN, and opens Yamux.
func (Dialer) Dial(ctx context.Context, cred transport.Credentials) (transport.Session, error) {
	if cred.RootCAs == nil {
		return nil, errors.New("yamux: gateway CA is required")
	}
	inner, err := (tunnelclient.Client{
		Addr:        cred.GatewayAddr,
		ServerName:  cred.ServerName,
		RootCAs:     cred.RootCAs,
		Certificate: cred.Certificate,
	}).Dial(ctx)
	if err != nil {
		return nil, err
	}
	return &session{inner: inner}, nil
}

type session struct {
	inner *tunnelclient.Session
	once  sync.Once
	err   error
}

func (s *session) Accept(ctx context.Context) (net.Conn, error) {
	st, err := s.inner.Accept(ctx)
	if err != nil {
		if metadata(err) {
			return nil, fmtMetadata(err)
		}
		return nil, err
	}
	if _, ok := st.ClientAddr(); !ok {
		_ = st.Close()
		return nil, transport.ErrMetadata
	}
	return &deadlineConn{Conn: st}, nil
}

// deadlineConn turns Yamux's deadline error into the standard temporary
// timeout. crypto/tls permanently disables a connection when a read fails
// with an error whose Temporary method is false. Yamux reports deadlines
// that way, and net/http aborts its background read with a past deadline
// before hijacking a WebSocket. A TCP connection survives that abort.
type deadlineConn struct{ net.Conn }

func (c *deadlineConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	return n, normalizeDeadline(err)
}

func (c *deadlineConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	return n, normalizeDeadline(err)
}

func normalizeDeadline(err error) error {
	if errors.Is(err, hyamux.ErrTimeout) {
		return os.ErrDeadlineExceeded
	}
	return err
}

func (s *session) Close() error {
	s.once.Do(func() { s.err = s.inner.Close() })
	return s.err
}

// TransportErr exposes the first transport I/O error for disconnect reasons.
func (s *session) TransportErr() error { return s.inner.TransportErr() }

func metadata(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "PROXY") || strings.Contains(msg, "proxyproto")
}

func fmtMetadata(err error) error {
	return errors.Join(transport.ErrMetadata, err)
}
