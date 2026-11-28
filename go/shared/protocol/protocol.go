// Package protocol is the v1 contract shared by the gateway and the agent.
// Agents in other repositories implement this document; they do not need to
// import the module. The constants below are the values tests lock in.
package protocol

import (
	"io"
	"time"

	"github.com/hashicorp/yamux"
)

const (
	// Version is the IdeonLab tunnel protocol version.
	Version = 1
	// ALPN is the required TLS application protocol for the transport.
	ALPN = "ideonlab-tunnel/1"
	// ProxyVersion is PROXY protocol v2. It is written by the gateway at the
	// start of every data stream, before the unmodified TLS ClientHello.
	ProxyVersion = 2

	MaxStreamsPerController = 100
	MaxStreamsTotal         = 10000
	MaxSessions             = 2000
	MaxPendingHandshakes    = 256
	MaxStreamOpensPerSecond = 200
	MaxClientHelloBytes     = 64 << 10
	MaxRecords              = 32

	HandshakeTimeout   = 5 * time.Second
	KeepAliveInterval  = 30 * time.Second
	StreamOpenTimeout  = 10 * time.Second
	StreamCloseTimeout = 30 * time.Second
	WriteTimeout       = 10 * time.Second
	StreamWindowBytes  = 256 * 1024
	// StreamIdleTimeout bounds a spliced user stream with no traffic in either
	// direction. It reaps half-dead TCP (internet loss without FIN/RST) and
	// slow clients that never read. Activity in one direction keeps both
	// alive, so one-way camera streams and long Home Assistant WebSockets
	// (ping/pong at least every minute) are not cut.
	StreamIdleTimeout = 5 * time.Minute

	ReconnectPerMinute = 10
	ReconnectDelay     = 2 * time.Second

	AgentCredentialPrefix = "idl_agent_"
	EnrollmentPrefix      = "idl_enroll_"

	LocalUpstream = "127.0.0.1:8123"
)

// YamuxConfig returns the session settings both sides must use.
// The agent is the Yamux client. The gateway is the Yamux server.
// The agent must not open streams. The gateway opens one stream per user TCP
// connection and closes any stream the agent opens.
func YamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.AcceptBacklog = 64
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = KeepAliveInterval
	cfg.ConnectionWriteTimeout = WriteTimeout
	cfg.MaxStreamWindowSize = StreamWindowBytes
	cfg.StreamOpenTimeout = StreamOpenTimeout
	cfg.StreamCloseTimeout = StreamCloseTimeout
	cfg.LogOutput = io.Discard
	return cfg
}
