// Package server implements the companion's request pipeline and HTTP wiring
// (specification section 2, FR-1..FR-4, FR-6): bearer-token authentication,
// subject validation, header sanitization/injection, scope and route
// authorization, health endpoints, and hand-off to the streaming proxy.
//
// Per-request pipeline order (normative, specification section 2):
//
//  1. Exact-match health/metrics paths bypass auth (GET only; non-GET -> 405).
//  2. Method allow-list -> 405 with Allow; path canonicalization -> 400.
//     Both run before auth so bogus requests never consume JWKS work.
//  3. Bearer extraction + OIDC validation -> 401 (WWW-Authenticate: Bearer).
//  4. Subject claim validation -> 401 invalid_subject.
//  5. Strip client x-user-id / configured strip prefixes (all case variants).
//  6. Blocked path prefixes -> 403 path_blocked; route match (default-deny)
//     -> 403 route_not_allowed; scope check -> 403 insufficient_scope.
//  7. Resolve trace id, inject Authorization: Bearer <hindsight key>, exactly
//     one user-id header, and the trace header.
//  8. Proxy.Forward (streaming, request-body cap).
//  9. Emit one structured access-log line (the obs middleware emits metrics).
//
// Every request is access-logged exactly once, including rejections and
// observability endpoints; rejections carry a machine-readable reason.
package server

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rafaelkallis/hindsight-oidc/internal/authz"
	"github.com/rafaelkallis/hindsight-oidc/internal/headers"
	"github.com/rafaelkallis/hindsight-oidc/internal/obs"
	"github.com/rafaelkallis/hindsight-oidc/internal/oidc"
	"github.com/rafaelkallis/hindsight-oidc/internal/proxy"
)

// Options configures the Server. Observability paths are restart-only.
type Options struct {
	// HealthzPath / ReadyzPath / MetricsPath are the exact observability
	// paths served with auth bypassed; empty disables the endpoint.
	HealthzPath string
	ReadyzPath  string
	MetricsPath string
	// Logger receives pipeline events (including access-log lines); nil
	// falls back to slog.Default().
	Logger *slog.Logger
}

// RuntimeConfig carries everything the pipeline needs from the current
// configuration snapshot. It is rebuilt and swapped wholesale on SIGHUP
// reload (SetConfig); restart-only settings (oidc.*, hindsight.base_url,
// server.listen_addr/timeouts/limits, observability paths) are NOT part of
// this struct and stay bound to the startup instance.
type RuntimeConfig struct {
	// Validator authenticates bearer tokens (FR-1). Required.
	Validator *oidc.Validator
	// Policy is the compiled ordered route->scope allow-list (FR-2).
	Policy *authz.Policy
	// Headers sanitizes ingress and injects upstream headers (FR-3).
	Headers *headers.Processor
	// AllowedMethods is the configured method allow-list (FR-4.1).
	AllowedMethods []string
	// MaxRequestBodyBytes caps streaming request bodies (FR-4.4; 0 = no cap).
	MaxRequestBodyBytes int64
	// BlockedPathPrefixes rejects matching decoded paths with 403 (FR-4.2).
	BlockedPathPrefixes []string
	// SubjectClaim names the claim injected as the user-id header (FR-1.7).
	SubjectClaim string
	// ScopeClaimNames lists the claims searched for granted scopes (FR-2.1).
	ScopeClaimNames []string
	// TraceIDHeader is the response/upstream trace header name (FR-3.4).
	TraceIDHeader string
}

// Proxy is the upstream-forwarding surface the server needs. *proxy.Proxy
// satisfies it.
type Proxy interface {
	Forward(w http.ResponseWriter, r *http.Request, maxRequestBodyBytes int64) proxy.Result
}

// Server is the fully wired companion HTTP handler. Build it with New.
type Server struct {
	// cfg is the current RuntimeConfig snapshot, replaced atomically by
	// SetConfig from the reload goroutine. Each request loads it once at
	// entry so it observes a single consistent snapshot.
	cfg    atomic.Pointer[RuntimeConfig]
	opts   Options
	logger *slog.Logger
	proxy  Proxy
	obs    *obs.Obs
	access *obs.AccessLogger
}

// New builds the Server. cfg must be non-nil; p is the streaming proxy; o may
// be nil in tests (disables metrics and the /metrics endpoint).
func New(cfg *RuntimeConfig, p Proxy, o *obs.Obs, opts Options) *Server {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	s := &Server{
		opts:   opts,
		logger: opts.Logger,
		proxy:  p,
		obs:    o,
		access: obs.NewAccessLogger(opts.Logger),
	}
	s.cfg.Store(cfg)
	return s
}

// SetConfig swaps in a reloaded configuration snapshot atomically. Requests
// already in flight keep the snapshot they started with.
func (s *Server) SetConfig(cfg *RuntimeConfig) { s.cfg.Store(cfg) }

// Handler returns the root HTTP handler (the obs middleware wraps it).
func (s *Server) Handler() http.Handler { return s }

// ServeHTTP runs the pipeline, captures status/bytes, and emits exactly one
// access-log line per request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	cfg := s.cfg.Load()
	sw := &statusWriter{ResponseWriter: w}
	st := &pipelineState{route: obs.RouteUnknown}

	s.handle(sw, r, cfg, st)

	s.access.Log(st.accessEntry(r, sw, start))
}

// handle executes the pipeline steps for one request. cfg is the snapshot
// loaded at request entry.
func (s *Server) handle(w *statusWriter, r *http.Request, cfg *RuntimeConfig, st *pipelineState) {
	// 1. Exact-match health/metrics bypass (FR-4.7).
	switch {
	case s.opts.HealthzPath != "" && r.URL.Path == s.opts.HealthzPath:
		s.serveHealth(w, r, true, st)
		return
	case s.opts.ReadyzPath != "" && r.URL.Path == s.opts.ReadyzPath:
		s.serveHealth(w, r, false, st)
		return
	case s.opts.MetricsPath != "" && r.URL.Path == s.opts.MetricsPath:
		s.serveMetrics(w, r, st)
		return
	}

	// 2a. Method allow-list before auth (FR-4.1).
	if !methodAllowed(cfg.AllowedMethods, r.Method) {
		st.reject(reasonMethodNotAllowed)
		w.Header().Set("Allow", strings.Join(cfg.AllowedMethods, ", "))
		proxy.WriteJSONError(w, http.StatusMethodNotAllowed, reasonMethodNotAllowed)
		return
	}
	// 2b. Path canonicalization fail-closed (FR-4.3), before auth.
	if !validPath(r) {
		st.reject(reasonInvalidPath)
		proxy.WriteJSONError(w, http.StatusBadRequest, reasonInvalidPath)
		return
	}

	// 3. Bearer token extraction + OIDC validation (FR-1).
	token, err := bearerToken(r)
	if err != nil {
		reason := obs.ReasonMalformed
		if errors.Is(err, errNoAuthHeader) {
			reason = obs.ReasonMissingToken
		}
		s.authFailure(w, st, reason, err)
		return
	}
	claims, err := cfg.Validator.ParseAndValidate(token)
	if err != nil {
		s.authFailure(w, st, authFailureReason(err), err)
		return
	}

	// 4. Validate the configured subject claim (FR-1.7).
	subject, ok := usableSubject(claims.Raw, cfg.SubjectClaim)
	if !ok {
		s.authFailure(w, st, obs.ReasonInvalidSubject, errInvalidSubject)
		return
	}
	st.userID = subject

	// 5. Strip untrusted client headers before routing/injection (FR-3.1/3.6).
	headersProc := cfg.Headers
	headersProc.StripPhase(r)

	// 6. Blocked prefixes, route match (default-deny), scope check.
	if isBlockedPath(r.URL.Path, cfg.BlockedPathPrefixes) {
		st.route = obs.RouteBlocked
		st.reject(obs.ReasonPathBlocked)
		obs.SetPathTemplate(r, obs.RouteBlocked)
		s.authzFailure(obs.ReasonPathBlocked)
		proxy.WriteJSONError(w, http.StatusForbidden, obs.ReasonPathBlocked)
		return
	}
	match, matched := cfg.Policy.Match(r.Method, r.URL.Path)
	if !matched {
		st.route = obs.RouteDenied
		st.reject(obs.ReasonRouteNotAllowed)
		obs.SetPathTemplate(r, obs.RouteDenied)
		s.authzFailure(obs.ReasonRouteNotAllowed)
		proxy.WriteJSONError(w, http.StatusForbidden, obs.ReasonRouteNotAllowed)
		return
	}
	st.route = match.Route
	st.requiredScope = match.Scope
	obs.SetPathTemplate(r, match.Route)

	scopes := authz.ExtractScopes(claims.Raw, cfg.ScopeClaimNames)
	if !authz.HasScope(scopes, match.Scope) {
		st.reject(obs.ReasonInsufficientScope)
		s.authzFailure(obs.ReasonInsufficientScope)
		w.Header().Set("WWW-Authenticate",
			fmt.Sprintf(`Bearer error="insufficient_scope", scope="%s"`, match.Scope))
		proxy.WriteJSONError(w, http.StatusForbidden, obs.ReasonInsufficientScope)
		return
	}

	// 7. Trace id resolution, trusted header injection, response echo.
	traceID := headersProc.ResolveTraceID(r.Header)
	st.setTraceID(traceID)
	traceHeader := headersProc.TraceIDHeader()
	upstreamHeader := r.Header.Clone()
	headersProc.InjectPhase(upstreamHeader, subject)
	upstreamHeader.Set(traceHeader, traceID)
	r.Header = upstreamHeader
	w.traceHeader = traceHeader
	w.traceID = traceID
	w.Header().Set(traceHeader, traceID)

	// 8. Forward to the streaming proxy (FR-4).
	res := s.proxy.Forward(w, r, cfg.MaxRequestBodyBytes)
	st.upstreamStatus = res.UpstreamStatus
	st.bytesIn = res.BytesIn
	if res.Reason != "" {
		st.reject(res.Reason)
	}
}

// serveHealth implements /healthz (liveness: always 200) and /readyz
// (readiness: config loaded AND the validator's initial JWKS load succeeded,
// 200 or 503; FR-6.3, TC-OBS-02). Non-GET -> 405.
func (s *Server) serveHealth(w http.ResponseWriter, r *http.Request, liveness bool, st *pipelineState) {
	if r.Method != http.MethodGet {
		st.reject(reasonMethodNotAllowed)
		w.Header().Set("Allow", http.MethodGet)
		proxy.WriteJSONError(w, http.StatusMethodNotAllowed, reasonMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if liveness {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
		return
	}
	cfg := s.cfg.Load()
	ready := cfg != nil && cfg.Validator != nil && cfg.Validator.Ready()
	if ready {
		_, _ = w.Write([]byte(`{"status":"ready"}`))
		return
	}
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte(`{"status":"not ready"}`))
}

// serveMetrics serves the Prometheus exposition on the exact metrics path
// (GET only; non-GET -> 405).
func (s *Server) serveMetrics(w http.ResponseWriter, r *http.Request, st *pipelineState) {
	if r.Method != http.MethodGet {
		st.reject(reasonMethodNotAllowed)
		w.Header().Set("Allow", http.MethodGet)
		proxy.WriteJSONError(w, http.StatusMethodNotAllowed, reasonMethodNotAllowed)
		return
	}
	if s.obs == nil {
		http.NotFound(w, r)
		return
	}
	s.obs.Handler().ServeHTTP(w, r)
}

// authFailure writes the FR-1 401 response, records the metric, and sets the
// access-log reason. Error text is logged at debug level and never contains
// the token (oidc sentinels are generic).
func (s *Server) authFailure(w *statusWriter, st *pipelineState, reason string, err error) {
	if s.obs != nil {
		s.obs.AuthFailure(reason)
	}
	st.reject(reason)
	if err != nil {
		s.logger.Debug("authentication failed", "reason", reason, "error", err.Error())
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	proxy.WriteJSONError(w, http.StatusUnauthorized, reason)
}

// authzFailure records a hindsight_oidc_authz_failures_total increment.
func (s *Server) authzFailure(reason string) {
	if s.obs != nil {
		s.obs.AuthzFailure(reason)
	}
}

// authFailureReason maps an oidc sentinel error to an obs reason label.
func authFailureReason(err error) string {
	switch {
	case errors.Is(err, oidc.ErrMissingToken):
		return obs.ReasonMissingToken
	case errors.Is(err, oidc.ErrMalformed):
		return obs.ReasonMalformed
	case errors.Is(err, oidc.ErrAlgorithmRejected):
		return obs.ReasonAlgorithmRejected
	case errors.Is(err, oidc.ErrInvalidSignature):
		return obs.ReasonInvalidSignature
	case errors.Is(err, oidc.ErrExpired):
		return obs.ReasonExpired
	case errors.Is(err, oidc.ErrNotYetValid):
		return obs.ReasonNotYetValid
	case errors.Is(err, oidc.ErrIssuerMismatch):
		return obs.ReasonIssuerMismatch
	case errors.Is(err, oidc.ErrAudienceMismatch):
		return obs.ReasonAudienceMismatch
	case errors.Is(err, oidc.ErrNotReady):
		return obs.ReasonJWKSUnavailable
	default:
		return obs.ReasonOther
	}
}

// bearerToken extracts the bearer token from the Authorization header
// (FR-1.1): exactly one Authorization header, scheme matched
// case-insensitively, non-empty token with no internal whitespace.
func bearerToken(r *http.Request) (string, error) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		return "", errNoAuthHeader
	}
	if len(values) > 1 {
		return "", errBadAuthHeader
	}
	h := strings.TrimSpace(values[0])
	scheme, rest, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", errBadAuthHeader
	}
	token := strings.TrimSpace(rest)
	if token == "" || strings.ContainsAny(token, " \t,") {
		return "", errBadAuthHeader
	}
	return token, nil
}

// usableSubject validates the configured subject claim value per FR-1.7:
// must be a string, non-empty, at most 256 bytes, and only visible ASCII
// (0x21-0x7E), preventing header injection.
func usableSubject(raw map[string]any, claim string) (string, bool) {
	v, ok := raw[claim]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	if !ok || s == "" || len(s) > 256 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7E {
			return "", false
		}
	}
	return s, true
}

// methodAllowed reports whether m is in the configured allow-list.
func methodAllowed(allowed []string, m string) bool {
	for _, a := range allowed {
		if a == m {
			return true
		}
	}
	return false
}

// validPath implements the fail-closed path canonicalization check (FR-4.3):
// reject raw paths containing encoded slashes/backslashes (%2F/%5C, any
// case), and decoded paths with dot segments (./..) or empty segments (//,
// trailing /, root /). The query string is not part of the check.
func validPath(r *http.Request) bool {
	raw := strings.ToLower(r.URL.EscapedPath())
	if strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") {
		return false
	}
	p := r.URL.Path
	if p == "" || !strings.HasPrefix(p, "/") {
		return false
	}
	for _, seg := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// isBlockedPath reports whether the decoded path equals or starts with any
// configured blocked prefix.
func isBlockedPath(path string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if prefix != "" && strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}
