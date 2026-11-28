package observ

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
)

// DBTracer measures PostgreSQL queries and logs failures. It never logs SQL
// arguments, tokens or row content. A nil registerer keeps only logging; the
// gateway uses that mode because its metrics live in its own registry.
type DBTracer struct {
	log      *slog.Logger
	duration *prometheus.HistogramVec
	errors   *prometheus.CounterVec
}

// NewDBTracer builds a tracer. When reg is non-nil the query metrics are
// registered on it; the API passes observ.Registry.
func NewDBTracer(log *slog.Logger, reg prometheus.Registerer) *DBTracer {
	if log == nil {
		log = slog.Default()
	}
	t := &DBTracer{log: log}
	if reg != nil {
		t.duration = DBQueryDuration
		t.errors = DBErrors
		for _, c := range []prometheus.Collector{t.duration, t.errors} {
			if err := reg.Register(c); err != nil {
				if _, ok := err.(prometheus.AlreadyRegisteredError); !ok {
					panic(err)
				}
			}
		}
	}
	return t
}

type dbTraceKey struct{}

type dbTraceStart struct {
	at time.Time
	op string
}

// TraceQueryStart implements pgx.QueryTracer.
func (t *DBTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, dbTraceKey{}, dbTraceStart{at: time.Now(), op: SQLOp(data.SQL)})
}

// TraceQueryEnd implements pgx.QueryTracer.
func (t *DBTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	st, ok := ctx.Value(dbTraceKey{}).(dbTraceStart)
	if !ok {
		return
	}
	d := time.Since(st.at)
	if t.duration != nil {
		t.duration.WithLabelValues(st.op).Observe(d.Seconds())
	}
	if data.Err != nil && !errors.Is(data.Err, pgx.ErrNoRows) {
		if t.errors != nil {
			t.errors.WithLabelValues(st.op).Inc()
		}
		t.log.Error("database query failed", "op", st.op, "duration_ms", d.Milliseconds(), "err", data.Err)
	}
}

// SQLOp reduces a statement to its verb so labels stay bounded.
func SQLOp(sql string) string {
	sql = strings.TrimSpace(sql)
	if i := strings.IndexAny(sql, " \t\r\n("); i > 0 {
		sql = sql[:i]
	}
	switch strings.ToUpper(sql) {
	case "SELECT", "INSERT", "UPDATE", "DELETE", "BEGIN", "COMMIT", "ROLLBACK", "WITH", "CREATE", "ALTER", "DROP":
		return strings.ToLower(sql)
	default:
		return "other"
	}
}