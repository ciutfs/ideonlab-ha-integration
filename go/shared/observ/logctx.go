// Package observ provides structured logging context and control-plane
// metrics. It never carries secrets: only identifiers, reasons and timings.
package observ

import (
	"context"
	"log/slog"
)

type ctxKey int

const (
	keyRequestID ctxKey = iota
	keyConnectionID
	keyTunnelID
	keyAgentID
	keyUserID
)

// WithRequestID attaches the HTTP request id.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, keyRequestID, id)
}

// RequestID returns the attached request id, or "".
func RequestID(ctx context.Context) string { return str(ctx, keyRequestID) }

// WithConnectionID attaches one transport connection id (agent or user TCP).
func WithConnectionID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, keyConnectionID, id)
}

// ConnectionID returns the attached connection id, or "".
func ConnectionID(ctx context.Context) string { return str(ctx, keyConnectionID) }

// WithTunnelID attaches the controller UUID whose tunnel is used.
func WithTunnelID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, keyTunnelID, id)
}

// TunnelID returns the attached tunnel id, or "".
func TunnelID(ctx context.Context) string { return str(ctx, keyTunnelID) }

// WithAgentID attaches the controller UUID acting as the agent principal.
func WithAgentID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, keyAgentID, id)
}

// AgentID returns the attached agent id, or "".
func AgentID(ctx context.Context) string { return str(ctx, keyAgentID) }

// WithUserID attaches the account UUID. Use only where the user is authenticated.
func WithUserID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, keyUserID, id)
}

// UserID returns the attached user id, or "".
func UserID(ctx context.Context) string { return str(ctx, keyUserID) }

func str(ctx context.Context, key ctxKey) string {
	v, _ := ctx.Value(key).(string)
	return v
}

// FromContext returns base enriched with the identifiers present in ctx.
// It adds no request payloads, tokens, keys or user content.
func FromContext(ctx context.Context, base *slog.Logger) *slog.Logger {
	if base == nil {
		base = slog.Default()
	}
	if v := RequestID(ctx); v != "" {
		base = base.With("request_id", v)
	}
	if v := ConnectionID(ctx); v != "" {
		base = base.With("connection_id", v)
	}
	if v := TunnelID(ctx); v != "" {
		base = base.With("tunnel_id", v)
	}
	if v := AgentID(ctx); v != "" {
		base = base.With("agent_id", v)
	}
	if v := UserID(ctx); v != "" {
		base = base.With("user_id", v)
	}
	return base
}