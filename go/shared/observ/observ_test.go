package observ

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestFromContextAddsOnlyIdentifiers(t *testing.T) {
	ctx := context.Background()
	ctx = WithRequestID(ctx, "req-1")
	ctx = WithConnectionID(ctx, "conn-1")
	ctx = WithTunnelID(ctx, "tun-1")
	ctx = WithAgentID(ctx, "agent-1")
	ctx = WithUserID(ctx, "user-1")
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	FromContext(ctx, log).Info("event")
	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"request_id": "req-1", "connection_id": "conn-1", "tunnel_id": "tun-1",
		"agent_id": "agent-1", "user_id": "user-1",
	} {
		if rec[key] != want {
			t.Fatalf("%s = %v, want %s", key, rec[key], want)
		}
	}
}

func TestFromContextEmpty(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	FromContext(context.Background(), log).Info("event")
	if strings.Contains(buf.String(), "request_id") || strings.Contains(buf.String(), "user_id") {
		t.Fatalf("empty context must not add ids: %s", buf.String())
	}
	if RequestID(context.Background()) != "" || UserID(context.Background()) != "" {
		t.Fatal("getters must return empty string")
	}
}

func TestSQLOp(t *testing.T) {
	cases := map[string]string{
		"SELECT 1":                  "select",
		"  UPDATE users SET x=1":    "update",
		"INSERT INTO users VALUES":  "insert",
		"DELETE FROM users":         "delete",
		"BEGIN":                     "begin",
		"COMMIT":                    "commit",
		"ROLLBACK":                  "rollback",
		"WITH x AS (SELECT 1)":      "with",
		"VACUUM":                    "other",
		"":                          "other",
		"SELECT($1)":                "select",
	}
	for sql, want := range cases {
		if got := SQLOp(sql); got != want {
			t.Errorf("SQLOp(%q) = %q, want %q", sql, got, want)
		}
	}
}

func TestDBTracerRecordsAndLogsErrors(t *testing.T) {
	reg := prometheus.NewRegistry()
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	tr := NewDBTracer(log, reg)
	ctx := tr.TraceQueryStart(context.Background(), nil, pgx.TraceQueryStartData{SQL: "SELECT secret_value FROM users WHERE token=$1", Args: []any{"secret"}})
	before := testutil.ToFloat64(DBErrors.WithLabelValues("select"))
	tr.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{Err: errors.New("connection refused")})
	if n := testutil.ToFloat64(DBErrors.WithLabelValues("select")) - before; n != 1 {
		t.Fatalf("db errors delta = %v, want 1", n)
	}
	out := buf.String()
	if !strings.Contains(out, "database query failed") || !strings.Contains(out, "connection refused") {
		t.Fatalf("error must be logged: %s", out)
	}
	if strings.Contains(out, "secret") || strings.Contains(out, "SELECT secret_value") {
		t.Fatalf("SQL text and arguments must not be logged: %s", out)
	}
}

func TestDBTracerIgnoresNoRows(t *testing.T) {
	var buf bytes.Buffer
	tr := NewDBTracer(slog.New(slog.NewJSONHandler(&buf, nil)), nil)
	ctx := tr.TraceQueryStart(context.Background(), nil, pgx.TraceQueryStartData{SQL: "SELECT 1"})
	before := testutil.ToFloat64(DBErrors.WithLabelValues("select"))
	tr.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{Err: pgx.ErrNoRows})
	if testutil.ToFloat64(DBErrors.WithLabelValues("select")) != before {
		t.Fatal("ErrNoRows must not count as an error")
	}
	if buf.Len() != 0 {
		t.Fatalf("ErrNoRows must not log: %s", buf.String())
	}
}

func TestDBTracerLogOnlyMode(t *testing.T) {
	var buf bytes.Buffer
	tr := NewDBTracer(slog.New(slog.NewJSONHandler(&buf, nil)), nil)
	ctx := tr.TraceQueryStart(context.Background(), nil, pgx.TraceQueryStartData{SQL: "UPDATE controllers SET status=$1"})
	tr.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{Err: errors.New("boom")})
	if !strings.Contains(buf.String(), "database query failed") {
		t.Fatal("log-only mode must still log errors")
	}
}