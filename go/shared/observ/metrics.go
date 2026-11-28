package observ

import "github.com/prometheus/client_golang/prometheus"

// Registry holds control-plane metrics. The API exposes it behind the
// protected /metrics endpoint. Services increment these counters directly;
// no identifier of a user, agent, tunnel or domain is ever a label.
var Registry = prometheus.NewRegistry()

var (
	// HTTPRequests counts API requests by method, route pattern and status.
	HTTPRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ideonlab_api_http_requests_total",
		Help: "API HTTP requests.",
	}, []string{"method", "route", "status"})

	// HTTPDuration observes API latency; P50/P95/P99 come from histogram_quantile.
	HTTPDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "ideonlab_api_http_request_duration_seconds",
		Help:    "API HTTP request duration.",
		Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
	}, []string{"method", "route"})

	// HTTPErrors counts API responses with status >= 400.
	HTTPErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ideonlab_api_http_errors_total",
		Help: "API HTTP responses with status >= 400.",
	}, []string{"method", "route", "status"})

	// AuthFailures counts rejected authentications by reason.
	AuthFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ideonlab_api_auth_failures_total",
		Help: "Authentication and authorization failures.",
	}, []string{"reason"})

	// RegistrationErrors counts registrations that failed before an account
	// was created or re-confirmed. Verification email delivery failures are
	// counted by MailErrors, not here.
	RegistrationErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ideonlab_api_registration_errors_total",
		Help: "Failed registration attempts.",
	}, []string{"reason"})

	// MailErrors counts transactional email delivery failures.
	MailErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ideonlab_api_mail_errors_total",
		Help: "Email delivery errors.",
	}, []string{"kind"})

	// SubscriptionErrors counts billing processing failures.
	SubscriptionErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ideonlab_api_subscription_errors_total",
		Help: "Subscription and payment processing errors.",
	}, []string{"op"})

	// SubscriptionNotifications counts lifecycle email delivery results by
	// notification kind. Labels are bounded (closed kind set, sent/failed).
	SubscriptionNotifications = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ideonlab_api_subscription_notifications_total",
		Help: "Subscription lifecycle notifications delivered or failed.",
	}, []string{"kind", "result"})

	// FrontendEvents counts first-party product analytics events reported by
	// the public site. Only the bounded event name is a label; no email,
	// token, user domain or other personal data is ever recorded here.
	FrontendEvents = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ideonlab_frontend_events_total",
		Help: "First-party frontend product events (no personal data).",
	}, []string{"event"})

	// CertIssuanceErrors counts initial transport certificate issuance failures.
	CertIssuanceErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ideonlab_api_certificate_issuance_errors_total",
		Help: "Transport certificate issuance errors.",
	}, []string{"reason"})

	// CertRenewalErrors counts transport certificate renewal failures.
	CertRenewalErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ideonlab_api_certificate_renewal_errors_total",
		Help: "Transport certificate renewal errors.",
	}, []string{"reason"})

	// ACMEErrors counts HTTP-01 challenge handling failures.
	ACMEErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ideonlab_api_acme_errors_total",
		Help: "ACME challenge errors.",
	}, []string{"op"})

	// DBQueryDuration observes PostgreSQL query latency by SQL verb.
	DBQueryDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "ideonlab_api_db_query_duration_seconds",
		Help:    "PostgreSQL query duration.",
		Buckets: []float64{0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5},
	}, []string{"op"})

	// DBErrors counts PostgreSQL query errors (ErrNoRows is not an error).
	DBErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ideonlab_api_db_errors_total",
		Help: "PostgreSQL query errors.",
	}, []string{"op"})

	// MetricsErrors counts failed metric collection passes against PostgreSQL.
	// It is incremented once per failed pass, not per scrape of a cached error.
	MetricsErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ideonlab_api_metrics_errors_total",
		Help: "Metric collection errors.",
	}, []string{"collector"})
)

func init() {
	Registry.MustRegister(
		HTTPRequests, HTTPDuration, HTTPErrors,
		AuthFailures, RegistrationErrors, MailErrors, SubscriptionErrors,
		SubscriptionNotifications, FrontendEvents,
		CertIssuanceErrors, CertRenewalErrors, ACMEErrors,
		MetricsErrors,
	)
	for _, collector := range []string{"db", "business"} {
		MetricsErrors.WithLabelValues(collector)
	}
	for _, reason := range []string{
		"invalid_credentials", "rate_limited", "email_not_verified", "account_blocked",
		"refresh_invalid", "token_invalid", "session_invalid", "agent_invalid", "csrf",
	} {
		AuthFailures.WithLabelValues(reason)
	}
	for _, reason := range []string{"validation", "rate_limited", "conflict", "internal"} {
		RegistrationErrors.WithLabelValues(reason)
	}
	for _, kind := range []string{"verification", "reset", "notice"} {
		MailErrors.WithLabelValues(kind)
	}
	for _, op := range []string{"checkout", "apply"} {
		SubscriptionErrors.WithLabelValues(op)
	}
	for _, kind := range []string{"activated", "renewed", "plan_changed", "expiring_7d", "expiring_3d", "expired"} {
		for _, result := range []string{"sent", "failed"} {
			SubscriptionNotifications.WithLabelValues(kind, result)
		}
	}
	for _, event := range []string{"pricing_view", "plan_select", "plan_connect_click", "contact_email_copy", "request_text_copy", "subscription_renew_click"} {
		FrontendEvents.WithLabelValues(event)
	}
	for _, op := range []string{"challenge_publish", "challenge_delete"} {
		ACMEErrors.WithLabelValues(op)
	}
	for _, reason := range []string{"csr_rejected", "blocked", "enrollment_invalid", "enrollment_expired", "enrollment_mismatch", "internal"} {
		CertIssuanceErrors.WithLabelValues(reason)
	}
	for _, reason := range []string{"csr_rejected", "blocked", "credential_revoked", "internal"} {
		CertRenewalErrors.WithLabelValues(reason)
	}
}
