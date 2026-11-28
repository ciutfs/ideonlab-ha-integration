package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

// ErrorRecorder wraps a transport conn and remembers the first I/O error.
// Yamux does not expose why a session died; the recorded transport error
// distinguishes a peer close, a network failure and a timeout. Errors caused
// by a local Close are ignored. It is safe for concurrent Read and Write.
//
// It also counts the bytes that actually crossed the transport in each
// direction. These are wire bytes (TLS records carrying Yamux frames), not
// user payload: the difference between them and the spliced payload is the
// transport overhead (framing + keepalive). Counting is two atomic adds on
// the existing Read/Write path, no extra lock and no payload inspection.
type ErrorRecorder struct {
	net.Conn
	mu      sync.Mutex
	err     error
	read    atomic.Int64
	written atomic.Int64
}

// NewErrorRecorder wraps conn. The wrapper keeps the conn's deadline methods.
func NewErrorRecorder(conn net.Conn) *ErrorRecorder {
	return &ErrorRecorder{Conn: conn}
}

func (r *ErrorRecorder) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	if n > 0 {
		r.read.Add(int64(n))
	}
	r.record(err)
	return n, err
}

func (r *ErrorRecorder) Write(p []byte) (int, error) {
	n, err := r.Conn.Write(p)
	if n > 0 {
		r.written.Add(int64(n))
	}
	r.record(err)
	return n, err
}

// TransportBytes returns the wire bytes read from and written to the
// transport since the recorder was created. They include TLS record and
// Yamux framing overhead and keepalive, not only user payload.
func (r *ErrorRecorder) TransportBytes() (read, written int64) {
	if r == nil {
		return 0, 0
	}
	return r.read.Load(), r.written.Load()
}

func (r *ErrorRecorder) record(err error) {
	if err == nil || strings.Contains(err.Error(), "use of closed network connection") {
		return
	}
	r.mu.Lock()
	if r.err == nil {
		r.err = err
	}
	r.mu.Unlock()
}

// LastErr returns the first transport error, or nil when the transport never
// failed (for example a Yamux keepalive or write timeout closed the session).
func (r *ErrorRecorder) LastErr() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

// IsTimeout reports whether err is an I/O deadline, including Yamux's
// deadline error type.
func IsTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// CloseReason maps a transport error to a disconnect reason. A nil error
// means the session ended without a transport failure: Yamux only does that
// on a keepalive or connection write timeout.
func CloseReason(err error) string {
	if err == nil {
		return "timeout"
	}
	if errors.Is(err, io.EOF) {
		return "peer_closed"
	}
	if IsTimeout(err) {
		return "timeout"
	}
	var verify *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	if errors.As(err, &verify) || errors.As(err, &unknown) || errors.As(err, &invalid) {
		return "certificate"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "certificate"):
		return "certificate"
	case strings.Contains(msg, "tls:"):
		return "protocol"
	case strings.Contains(msg, "protocol version"),
		strings.Contains(msg, "invalid msg type"),
		strings.Contains(msg, "yamux"),
		strings.Contains(msg, "go away"):
		return "protocol"
	default:
		return "network"
	}
}