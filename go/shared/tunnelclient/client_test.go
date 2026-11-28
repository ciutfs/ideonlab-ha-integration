package tunnelclient

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/pires/go-proxyproto"

	"github.com/ideonlab/connect/shared/protocol"
	"github.com/ideonlab/connect/shared/transport"
)

func TestTransportErrRecordsPeerClose(t *testing.T) {
	left, right := net.Pipe()
	server, err := yamux.Server(left, protocol.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	rec := transport.NewErrorRecorder(right)
	client, err := yamux.Client(rec, protocol.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess := &Session{conn: right, ys: client, rec: rec}
	t.Cleanup(func() { _ = sess.Close() })
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-client.CloseChan():
	case <-time.After(3 * time.Second):
		t.Fatal("session did not close")
	}
	if !errorsIsEOF(sess.TransportErr()) {
		t.Fatalf("transport err %v, want EOF", sess.TransportErr())
	}
}

func errorsIsEOF(err error) bool { return err == io.EOF }

func TestRejectsBadProxyAndReadsTheNextStream(t *testing.T) {
	left, right := net.Pipe()
	server, err := yamux.Server(left, protocol.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	client, err := yamux.Client(right, protocol.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess := &Session{conn: right, ys: client}
	t.Cleanup(func() { _ = sess.Close(); _ = server.Close() })

	bad, err := server.Open()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.Write([]byte("not-a-proxy-header")); err != nil {
		t.Fatal(err)
	}
	_ = bad.Close()

	good, err := server.Open()
	if err != nil {
		t.Fatal(err)
	}
	header := proxyproto.HeaderProxyFromAddrs(protocol.ProxyVersion,
		&net.TCPAddr{IP: net.ParseIP("203.0.113.8"), Port: 51515},
		&net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 443})
	if _, err := header.WriteTo(good); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(good, "OK"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := sess.Accept(ctx); err == nil {
		t.Fatal("expected bad PROXY metadata to fail")
	}
	st, err := sess.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "OK" {
		t.Fatalf("body %q", buf)
	}
	addr, ok := st.ClientAddr()
	if !ok || addr.IP.String() != "203.0.113.8" || addr.Port != 51515 {
		t.Fatalf("client addr %#v %v", addr, ok)
	}
}

func TestClientAddrVisitorPolicy(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"203.0.113.8", true},
		{"2001:db8::5", true},
		{"127.0.0.1", true}, // direct-connection local hop
		{"::1", true},
		{"0.0.0.0", false},
		{"169.254.169.254", false},
		{"fe80::1", false},
		{"224.0.0.1", false},
		{"ff02::1", false},
	}
	for _, c := range cases {
		s := &Stream{source: &net.TCPAddr{IP: net.ParseIP(c.ip), Port: 51515}}
		_, ok := s.ClientAddr()
		if ok != c.want {
			t.Errorf("ClientAddr(%s) ok=%v, want %v", c.ip, ok, c.want)
		}
	}
	s := &Stream{source: &net.TCPAddr{IP: net.ParseIP("203.0.113.8"), Port: 0}}
	if _, ok := s.ClientAddr(); ok {
		t.Error("zero port accepted")
	}
}

func TestRejectsProxyVersion1(t *testing.T) {
	left, right := net.Pipe()
	server, err := yamux.Server(left, protocol.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	client, err := yamux.Client(right, protocol.YamuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess := &Session{conn: right, ys: client}
	t.Cleanup(func() { _ = sess.Close(); _ = server.Close() })

	st, err := server.Open()
	if err != nil {
		t.Fatal(err)
	}
	header := proxyproto.HeaderProxyFromAddrs(1,
		&net.TCPAddr{IP: net.ParseIP("203.0.113.8"), Port: 1},
		&net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 443})
	if header == nil {
		t.Fatal("v1 header")
	}
	if _, err := header.WriteTo(st); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := sess.Accept(ctx); err == nil {
		t.Fatal("expected proxy v1 to be rejected")
	}
}
