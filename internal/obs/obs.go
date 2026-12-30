// Package obs implements the observability surface of the hindsight-oidc
// companion (spec FR-6, section 4 NFRs): Prometheus metrics for the proxy
// pipeline, a readiness gauge, and a structured access logger that never
// sees Authorization headers, tokens, API keys, or request bodies.
package obs

import (
	"log/slog"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metric names exposed by the companion, prefixed with hindsight_oidc_.
const (
	MetricRequestsTotal   = "hindsight_oidc_requests_total"
	MetricAuthFailures    = "hindsight_oidc_auth_failures_total"
	MetricAuthzFailures   = "hindsight_oidc_authz_failures_total"
	MetricUpstreamLatency = "hindsight_oidc_upstream_latency_seconds"
	MetricActiveStreams   = "hindsight_oidc_active_streams"
	MetricReady           = "hindsight_oidc_ready"

	LabelMethod       = "method"
	LabelStatus       = "status"
	LabelPathTemplate = "path_template"
	LabelReason       = "reason"
)

// Auth failure reasons accepted by AuthFailure.
const (
	ReasonMissingToken      = "missing_token"
	ReasonMalformed         = "malformed"
	ReasonAlgorithmRejected = "algorithm_rejected"
	ReasonInvalidSignature  = "invalid_signature"
	ReasonExpired           = "expired"
	ReasonNotYetValid       = "not_yet_valid"
	ReasonIssuerMismatch    = "issuer_mismatch"
	ReasonAudienceMismatch  = "audience_mismatch"
	ReasonInvalidSubject    = "invalid_subject"
	ReasonJWKSUnavailable   = "jwks_unavailable"
	ReasonOther             = "other"
)

// Authz failure reasons accepted by AuthzFailure.
const (
	ReasonInsufficientScope = "insufficient_scope"
	ReasonRouteNotAllowed   = "route_not_allowed"
	ReasonPathBlocked       = "path_blocked"
)

// Route label values that are not matched route patterns.
const (
	RouteBlocked = "blocked"
	RouteDenied  = "denied"
	RouteUnknown = "unknown"
)

// Obs owns the companion's Prometheus collectors. All methods are safe for
// concurrent use.
type Obs struct {
	requests    *prometheus.CounterVec
	authFails   *prometheus.CounterVec
	authzFails  *prometheus.CounterVec
	upstreamLat *prometheus.HistogramVec
	streams     prometheus.Gauge
	ready       prometheus.Gauge

	handler http.Handler
}

// New registers the companion metrics on reg and returns the Obs facade.
// Pass a fresh prometheus.NewRegistry() in tests and production. logger is
// accepted for interface stability; the metrics path itself does not log.
func New(reg *prometheus.Registry, logger *slog.Logger) *Obs {
	_ = logger
	o := &Obs{
		requests: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: MetricRequestsTotal,
				Help: "Requests handled by the companion, by method, path template, and status.",
			},
			[]string{LabelMethod, LabelPathTemplate, LabelStatus},
		),
		authFails: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: MetricAuthFailures,
				Help: "Authentication failures by reason.",
			},
			[]string{LabelReason},
		),
		authzFails: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: MetricAuthzFailures,
				Help: "Scope, route, and path authorization failures by reason.",
			},
			[]string{LabelReason},
		),
		upstreamLat: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    MetricUpstreamLatency,
				Help:    "Request latency observed by the companion, by response status.",
				Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300, 600},
			},
			[]string{LabelStatus},
		),
		streams: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: MetricActiveStreams,
				Help: "Currently open SSE (text/event-stream) responses.",
			},
		),
		ready: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: MetricReady,
				Help: "1 when config and initial JWKS load succeeded, 0 otherwise.",
			},
		),
	}
	reg.MustRegister(o.requests, o.authFails, o.authzFails, o.upstreamLat, o.streams, o.ready)
	o.ready.Set(0)
	o.handler = promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
	return o
}

// Handler serves the /metrics exposition from the registry passed to New.
func (o *Obs) Handler() http.Handler { return o.handler }

// AuthFailure increments hindsight_oidc_auth_failures_total{reason=reason}.
func (o *Obs) AuthFailure(reason string) {
	o.authFails.WithLabelValues(reason).Inc()
}

// AuthzFailure increments hindsight_oidc_authz_failures_total{reason=reason}
// (insufficient_scope, route_not_allowed, path_blocked).
func (o *Obs) AuthzFailure(reason string) {
	o.authzFails.WithLabelValues(reason).Inc()
}

// SetReady flips the hindsight_oidc_ready gauge (1 = ready, 0 = not ready).
func (o *Obs) SetReady(ready bool) {
	v := 0.0
	if ready {
		v = 1
	}
	o.ready.Set(v)
}
