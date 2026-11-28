package transport

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestCloseReason(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"no transport error", nil, "timeout"},
		{"eof", io.EOF, "peer_closed"},
		{"reset", errors.New("read tcp: connection reset by peer"), "network"},
		{"broken pipe", errors.New("write tcp: broken pipe"), "network"},
		{"deadline", os.ErrDeadlineExceeded, "timeout"},
		{"cert verify", errors.New("tls: failed to verify certificate: x509: certificate signed by unknown authority"), "certificate"},
		{"tls alert", errors.New("tls: bad record MAC"), "protocol"},
		{"yamux version", errors.New("invalid protocol version"), "protocol"},
		{"yamux goaway", errors.New("yamux protocol error"), "protocol"},
	}
	for _, c := range cases {
		if got := CloseReason(c.err); got != c.want {
			t.Errorf("%s: CloseReason(%v) = %q, want %q", c.name, c.err, got, c.want)
		}
	}
}

func TestIsTimeout(t *testing.T) {
	if !IsTimeout(os.ErrDeadlineExceeded) {
		t.Fatal("os deadline not detected")
	}
	if IsTimeout(io.EOF) {
		t.Fatal("eof reported as timeout")
	}
	if IsTimeout(nil) {
		t.Fatal("nil reported as timeout")
	}
}

func TestErrorRecorderFirstErrorWins(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	rec := NewErrorRecorder(left)
	first := errors.New("first failure")
	rec.record(first)
	rec.record(errors.New("second failure"))
	rec.record(nil)
	if rec.LastErr() != first {
		t.Fatalf("last err %v", rec.LastErr())
	}
}

func TestErrorRecorderIgnoresLocalClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	rec := NewErrorRecorder(client)
	_ = client.Close()
	_, _ = rec.Read(make([]byte, 1))
	if rec.LastErr() != nil {
		t.Fatalf("local close was recorded: %v", rec.LastErr())
	}
}

func TestErrorRecorderNilSafe(t *testing.T) {
	var rec *ErrorRecorder
	if rec.LastErr() != nil {
		t.Fatal("nil recorder returned an error")
	}
}

func TestErrorRecorderPassesDeadlines(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	rec := NewErrorRecorder(left)
	if err := rec.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	_, err := rec.Read(make([]byte, 1))
	if !IsTimeout(err) {
		t.Fatalf("deadline did not pass through: %v", err)
	}
}

func TestErrorRecorderTransportBytes(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	rec := NewErrorRecorder(left)

	go func() {
		_, _ = right.Write([]byte("hello"))
		buf := make([]byte, 16)
		n, _ := right.Read(buf)
		_ = n
	}()

	buf := make([]byte, 5)
	if _, err := io.ReadFull(rec, buf); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.Write([]byte("world!!")); err != nil {
		t.Fatal(err)
	}
	read, written := rec.TransportBytes()
	if read != 5 {
		t.Fatalf("read bytes: %d", read)
	}
	if written != 7 {
		t.Fatalf("written bytes: %d", written)
	}
}

func TestErrorRecorderTransportBytesNilSafe(t *testing.T) {
	var rec *ErrorRecorder
	if r, w := rec.TransportBytes(); r != 0 || w != 0 {
		t.Fatalf("nil recorder bytes: %d %d", r, w)
	}
}
