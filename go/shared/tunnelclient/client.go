// Package tunnelclient is the reference agent side of protocol v1.
// The agent is the TLS client and the Yamux client. It accepts streams opened
// by the gateway and does not open streams of its own.
package tunnelclient

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/pires/go-proxyproto"

	"github.com/ideonlab/connect/shared/protocol"
	"github.com/ideonlab/connect/shared/transport"
)

// Client dials the gateway transport listener.
type Client struct {
	Addr        string
	ServerName  string
	RootCAs     *x509.CertPool
	Certificate tls.Certificate
}

// Session is one multiplexed tunnel.
type Session struct {
	conn net.Conn
	ys   *yamux.Session
	rec  *transport.ErrorRecorder
}

// TransportErr returns the first transport I/O error, or nil. It lets the
// agent distinguish a peer close, a network failure and a timeout after the
// session ends.
func (s *Session) TransportErr() error {
	if s == nil {
		return nil
	}
	return s.rec.LastErr()
}

// Stream is one user connection. RemoteAddr is the address from PROXY protocol v2.
type Stream struct {
	net.Conn
	source net.Addr
}

// RemoteAddr returns the user address carried inside the authenticated tunnel.
func (s *Stream) RemoteAddr() net.Addr {
	if s.source != nil {
		return s.source
	}
	return s.Conn.RemoteAddr()
}

// ClientAddr returns the PROXY v2 source when it is a usable TCP address.
// Unspecified, link-local and multicast addresses are rejected: they are not
// visitors and must never be presented to Home Assistant as the client. A
// loopback source is allowed: it is the explicit direct-connection local hop
// (tests and direct connections), which the agent strips from X-Forwarded-For.
// In production the gateway's required-PROXY mode never forwards a local source.
func (s *Stream) ClientAddr() (*net.TCPAddr, bool) {
	if s == nil || s.source == nil {
		return nil, false
	}
	ta, ok := s.source.(*net.TCPAddr)
	if !ok || ta == nil || ta.IP == nil || ta.Port <= 0 {
		return nil, false
	}
	if ta.IP.IsUnspecified() || ta.IP.IsLinkLocalUnicast() || ta.IP.IsLinkLocalMulticast() ||
		ta.IP.IsInterfaceLocalMulticast() || ta.IP.IsMulticast() {
		return nil, false
	}
	return &net.TCPAddr{IP: append(net.IP(nil), ta.IP...), Port: ta.Port}, true
}

// Dial performs the mTLS and Yamux handshakes.
func (c Client) Dial(ctx context.Context) (*Session, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", c.Addr)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(raw, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		ServerName:   c.ServerName,
		RootCAs:      c.RootCAs,
		Certificates: []tls.Certificate{c.Certificate},
		NextProtos:   []string{protocol.ALPN},
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	if tlsConn.ConnectionState().NegotiatedProtocol != protocol.ALPN {
		tlsConn.Close()
		return nil, errors.New("tunnel: alpn mismatch")
	}
	rec := transport.NewErrorRecorder(tlsConn)
	ys, err := yamux.Client(rec, protocol.YamuxConfig())
	if err != nil {
		tlsConn.Close()
		return nil, err
	}
	return &Session{conn: tlsConn, ys: ys, rec: rec}, nil
}

// Close closes the tunnel.
func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	err := s.ys.Close()
	_ = s.conn.Close()
	return err
}

// Open is for tests that prove the gateway rejects agent-opened streams.
// A conforming agent does not call it.
func (s *Session) Open() (net.Conn, error) { return s.ys.Open() }

// Accept returns the next user stream. The PROXY header is removed, so the
// first bytes of the returned connection are the original TLS ClientHello.
func (s *Session) Accept(ctx context.Context) (*Stream, error) {
	st, err := s.ys.AcceptStreamWithContext(ctx)
	if err != nil {
		return nil, err
	}
	br := bufio.NewReader(st)
	_ = st.SetReadDeadline(time.Now().Add(protocol.HandshakeTimeout))
	header, err := proxyproto.Read(br)
	_ = st.SetReadDeadline(time.Time{})
	if err != nil {
		st.Close()
		return nil, err
	}
	if header.Version != protocol.ProxyVersion || header.Command != proxyproto.PROXY {
		st.Close()
		return nil, errors.New("tunnel: expected PROXY protocol v2")
	}
	return &Stream{Conn: readerConn{Conn: st, r: br}, source: header.SourceAddr}, nil
}

type readerConn struct {
	net.Conn
	r *bufio.Reader
}

func (c readerConn) Read(p []byte) (int, error) { return c.r.Read(p) }
