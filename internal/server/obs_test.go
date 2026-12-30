package server_test

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rafaelkallis/hindsight-oidc/internal/config"
	"github.com/rafaelkallis/hindsight-oidc/internal/obs"
	"github.com/rafaelkallis/hindsight-oidc/internal/testutil"
)

func entryString(t *testing.T, e testutil.LogEntry, key string) string {
	t.Helper()
	v, ok := e[key]
	if !ok {
		t.Fatalf("access entry missing %q: %v", key, e)
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("access entry %q = %T (%v), want string", key, v, v)
	}
	return s
}

func entryNumber(t *testing.T, e testutil.LogEntry, key string) float64 {
	t.Helper()
	v, ok := e[key]
	if !ok {
		t.Fatalf("access entry missing %q: %v", key, e)
	}
	f, ok := v.(float64)
	if !ok {
		t.Fatalf("access entry %q = %T (%v), want number", key, v, v)
	}
	return f
}

// TC-OBS-01: structured access log fields and log safety.
func TestTCObs01AccessLogFieldsAndSafety(t *testing.T) {
	h := newReadyHarness(t, nil)
	readTok := h.readToken()
	body := []byte(`{"query":"SECRET_BODY_MARKER"}`)
	queryPath := recallPath + "?query=SECRET_QUERY_MARKER&foo=bar"

	baseline := len(h.accessEntries())
	resp, respBody := h.call(t, http.MethodPost, queryPath, readTok, body, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("success request = %d %q", resp.StatusCode, respBody)
	}
	entries := h.waitNewAccess(t, baseline, 1, 3*time.Second)
	success := entries[0]

	// Success line: every required field is present and typed.
	if ts := entryString(t, success, "ts"); ts == "" {
		t.Error("success entry ts is empty")
	}
	if msg := entryString(t, success, "msg"); msg != "access" {
		t.Errorf("msg = %q, want access", msg)
	}
	if lvl := entryString(t, success, "level"); lvl != "INFO" {
		t.Errorf("level = %q, want INFO", lvl)
	}
	traceID := entryString(t, success, "trace_id")
	if traceID == "" {
		t.Error("success entry trace_id is empty")
	}
	if got := resp.Header.Get("X-Trace-Id"); got != traceID {
		t.Errorf("response trace header = %q, access trace_id = %q", got, traceID)
	}
	if got := entryString(t, success, "user_id"); got != defaultSubject {
		t.Errorf("user_id = %q, want %q", got, defaultSubject)
	}
	if got := entryString(t, success, "method"); got != http.MethodPost {
		t.Errorf("method = %q, want POST", got)
	}
	if got := entryString(t, success, "path"); got != recallPath {
		t.Errorf("path = %q, want %q (query must be excluded)", got, recallPath)
	}
	wantRoute := "/v1/default/banks/{bank_id}/memories/recall"
	if got := entryString(t, success, "route"); got != wantRoute {
		t.Errorf("route = %q, want %q", got, wantRoute)
	}
	if got := entryString(t, success, "required_scope"); got != "memory:read" {
		t.Errorf("required_scope = %q, want memory:read", got)
	}
	if got := entryNumber(t, success, "status"); got != http.StatusOK {
		t.Errorf("status = %v, want 200", got)
	}
	if got := entryNumber(t, success, "upstream_status"); got != http.StatusOK {
		t.Errorf("upstream_status = %v, want 200", got)
	}
	if got := entryNumber(t, success, "latency_ms"); got < 0 {
		t.Errorf("latency_ms = %v, want >= 0", got)
	}
	if got := entryNumber(t, success, "bytes_in"); got != float64(len(body)) {
		t.Errorf("bytes_in = %v, want %d", got, len(body))
	}
	if got := entryNumber(t, success, "bytes_out"); got != float64(len(respBody)) {
		t.Errorf("bytes_out = %v, want %d", got, len(respBody))
	}
	if _, ok := success["reason"]; ok {
		t.Errorf("success entry unexpectedly has reason: %v", success["reason"])
	}

	// Closed set of typed fields: no unknown keys, no serialized structs.
	allowed := map[string]bool{
		"ts": true, "level": true, "msg": true, "trace_id": true, "user_id": true,
		"method": true, "path": true, "route": true, "required_scope": true,
		"status": true, "upstream_status": true, "latency_ms": true,
		"bytes_in": true, "bytes_out": true, "reason": true,
	}
	for k, v := range success {
		if !allowed[k] {
			t.Errorf("success entry has unknown field %q", k)
		}
		switch v.(type) {
		case string, float64, bool:
		default:
			t.Errorf("success entry field %q has disallowed type %T", k, v)
		}
	}

	// 401 rejection: no user_id, reason present, route unknown.
	base401 := len(h.accessEntries())
	resp401, _ := h.callUnauth(t, http.MethodGet, graphPath)
	if resp401.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated request = %d, want 401", resp401.StatusCode)
	}
	rej401 := h.waitOneAccess(t, base401)
	if _, ok := rej401["user_id"]; ok {
		t.Errorf("401 entry has user_id: %v", rej401["user_id"])
	}
	if got := entryString(t, rej401, "reason"); got != obs.ReasonMissingToken {
		t.Errorf("401 reason = %q, want %q", got, obs.ReasonMissingToken)
	}
	if got := entryString(t, rej401, "route"); got != obs.RouteUnknown {
		t.Errorf("401 route = %q, want %q", got, obs.RouteUnknown)
	}
	if got := entryNumber(t, rej401, "status"); got != http.StatusUnauthorized {
		t.Errorf("401 status = %v", got)
	}
	if got := entryNumber(t, rej401, "upstream_status"); got != 0 {
		t.Errorf("401 upstream_status = %v, want 0", got)
	}
	if got := entryString(t, rej401, "required_scope"); got != "" {
		t.Errorf("401 required_scope = %q, want empty", got)
	}
	if got := entryString(t, rej401, "path"); got != graphPath {
		t.Errorf("401 path = %q, want %q", got, graphPath)
	}

	// 403 insufficient_scope: reason + route + required_scope, no upstream.
	noScope := h.noScopeToken()
	base403 := len(h.accessEntries())
	resp403, _ := h.call(t, http.MethodGet, graphPath, noScope, nil, nil)
	if resp403.StatusCode != http.StatusForbidden {
		t.Fatalf("no-scope request = %d, want 403", resp403.StatusCode)
	}
	rej403 := h.waitOneAccess(t, base403)
	if got := entryString(t, rej403, "reason"); got != obs.ReasonInsufficientScope {
		t.Errorf("403 reason = %q, want %q", got, obs.ReasonInsufficientScope)
	}
	if got := entryString(t, rej403, "route"); got != "/v1/default/banks/{bank_id}/graph" {
		t.Errorf("403 route = %q", got)
	}
	if got := entryString(t, rej403, "required_scope"); got != "memory:read" {
		t.Errorf("403 required_scope = %q, want memory:read", got)
	}
	if got := entryString(t, rej403, "user_id"); got != defaultSubject {
		t.Errorf("403 user_id = %q, want %q", got, defaultSubject)
	}
	if got := entryNumber(t, rej403, "upstream_status"); got != 0 {
		t.Errorf("403 upstream_status = %v, want 0", got)
	}

	// 403 route_not_allowed / path_blocked carry reasons and sentinel routes.
	baseDenied := len(h.accessEntries())
	respDenied, _ := h.call(t, http.MethodGet, "/v1/default/banks/user:u1/not-a-route", readTok, nil, nil)
	if respDenied.StatusCode != http.StatusForbidden {
		t.Fatalf("unknown-route request = %d, want 403", respDenied.StatusCode)
	}
	rejDenied := h.waitOneAccess(t, baseDenied)
	if got := entryString(t, rejDenied, "reason"); got != obs.ReasonRouteNotAllowed {
		t.Errorf("denied reason = %q", got)
	}
	if got := entryString(t, rejDenied, "route"); got != obs.RouteDenied {
		t.Errorf("denied route = %q, want %q", got, obs.RouteDenied)
	}

	baseBlocked := len(h.accessEntries())
	respBlocked, _ := h.call(t, http.MethodGet, "/mcp", readTok, nil, nil)
	if respBlocked.StatusCode != http.StatusForbidden {
		t.Fatalf("blocked request = %d, want 403", respBlocked.StatusCode)
	}
	rejBlocked := h.waitOneAccess(t, baseBlocked)
	if got := entryString(t, rejBlocked, "reason"); got != obs.ReasonPathBlocked {
		t.Errorf("blocked reason = %q", got)
	}
	if got := entryString(t, rejBlocked, "route"); got != obs.RouteBlocked {
		t.Errorf("blocked route = %q, want %q", got, obs.RouteBlocked)
	}

	// Every captured log line is valid JSON.
	if _, err := h.logs.Entries(); err != nil {
		t.Fatalf("captured log is not valid JSON-lines: %v", err)
	}

	// No JWT, service key, Authorization header, body bytes, or query string
	// appears in any log field.
	all := h.logs.String()
	for _, secret := range []string{
		readTok,
		noScope,
		testServiceKey,
		"Authorization",
		"Bearer ",
		"SECRET_BODY_MARKER",
		"SECRET_QUERY_MARKER",
		"query=",
	} {
		if strings.Contains(all, secret) {
			t.Errorf("captured logs contain forbidden value %q", secret)
		}
	}
}

// TC-OBS-02: liveness and readiness semantics across initial and subsequent
// JWKS outages.
func TestTCObs02LivenessReadiness(t *testing.T) {
	const refreshFailedMsg = "oidc: jwks refresh failed; keeping previously cached keys"
	h := newHarness(t, func(cfg string) string {
		cfg = replaceLine(cfg, `jwks_refresh_interval: "15m"`, `jwks_refresh_interval: "100ms"`)
		return replaceLine(cfg, `jwks_min_refresh_cooldown: "10s"`, `jwks_min_refresh_cooldown: "10ms"`)
	}, func(h *harness) {
		h.oidcMock.SetFault(testutil.FaultJWKS500)
	})
	readTok := h.readToken()

	// Before initial JWKS success: /healthz 200, /readyz 503, gauge 0.
	waitUntil(t, 2*time.Second, func() bool { return h.oidcMock.Requests.Count() >= 1 },
		"mock JWKS endpoint never received the initial fetch")
	for i := 0; i < 3; i++ {
		if resp, _ := h.callUnauth(t, http.MethodGet, "/healthz"); resp.StatusCode != http.StatusOK {
			t.Fatalf("/healthz before ready = %d, want 200", resp.StatusCode)
		}
		if resp, _ := h.callUnauth(t, http.MethodGet, "/readyz"); resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("/readyz before ready = %d, want 503", resp.StatusCode)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if v := metricValue(h.scrapeMetrics(t), obs.MetricReady, nil); v != 0 {
		t.Errorf("hindsight_oidc_ready before ready = %v, want 0", v)
	}
	// Tokens fail closed while JWKS is unavailable.
	if resp, body := h.call(t, http.MethodGet, graphPath, readTok, nil, nil); resp.StatusCode != http.StatusUnauthorized ||
		mustJSONField(t, body, "error") != obs.ReasonJWKSUnavailable {
		t.Errorf("token during JWKS outage = %d %q, want 401 jwks_unavailable", resp.StatusCode, body)
	}
	if got := h.authFailureCount(t, obs.ReasonJWKSUnavailable); got != 1 {
		t.Errorf("auth_failures{jwks_unavailable} = %v, want 1", got)
	}
	waitUntil(t, 2*time.Second, func() bool { return logMsgCount(h, refreshFailedMsg) >= 1 },
		"no JWKS refresh failure log during startup outage")

	// Recover: /readyz 200 and gauge 1.
	h.oidcMock.SetFault(testutil.FaultNone)
	waitUntil(t, 3*time.Second, func() bool {
		resp, err := h.client.Get(h.httpSrv.URL + "/readyz")
		if err != nil {
			return false
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, "/readyz never became 200 after JWKS recovery")
	waitUntil(t, 2*time.Second, func() bool {
		return metricValue(h.scrapeMetrics(t), obs.MetricReady, nil) == 1
	}, "hindsight_oidc_ready never became 1 after recovery")
	if resp, _ := h.callUnauth(t, http.MethodGet, "/healthz"); resp.StatusCode != http.StatusOK {
		t.Errorf("/healthz after ready = %d, want 200", resp.StatusCode)
	}
	if resp, body := h.call(t, http.MethodGet, graphPath, readTok, nil, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("valid request after ready = %d %q, want 200", resp.StatusCode, body)
	}

	// Subsequent outage after ready: stop mock JWKS, wait for a failed refresh.
	beforeFailures := logMsgCount(h, refreshFailedMsg)
	h.oidcMock.Close()
	waitForLogMsgCount(t, h, refreshFailedMsg, beforeFailures+1, 3*time.Second)

	// Ready stays 200 on cached keys; healthz 200; gauge stays 1.
	for i := 0; i < 3; i++ {
		if resp, _ := h.callUnauth(t, http.MethodGet, "/readyz"); resp.StatusCode != http.StatusOK {
			t.Fatalf("/readyz during subsequent outage = %d, want 200 (cached keys)", resp.StatusCode)
		}
		if resp, _ := h.callUnauth(t, http.MethodGet, "/healthz"); resp.StatusCode != http.StatusOK {
			t.Fatalf("/healthz during subsequent outage = %d, want 200", resp.StatusCode)
		}
	}
	if v := metricValue(h.scrapeMetrics(t), obs.MetricReady, nil); v != 1 {
		t.Errorf("hindsight_oidc_ready during subsequent outage = %v, want 1", v)
	}
	if resp, body := h.call(t, http.MethodGet, graphPath, readTok, nil, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("valid request during subsequent outage = %d %q, want 200", resp.StatusCode, body)
	}
}

// TC-OBS-03: Prometheus /metrics families, labels, and counts.
func TestTCObs03MetricsFamiliesAndLabels(t *testing.T) {
	h := newReadyHarness(t, nil)
	readTok := h.readToken()
	noScope := h.noScopeToken()

	before := h.scrapeMetrics(t)

	// Success.
	resp, body := h.call(t, http.MethodGet, graphPath, readTok, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("success = %d %q", resp.StatusCode, body)
	}

	// Auth failures: one per reason reachable at runtime (jwks_unavailable is
	// covered in TC-OBS-02, it only occurs before the initial JWKS load).
	type authCase struct {
		reason string
		token  string
	}
	otherKey := testutil.MustNewRSAKeyPair()
	badSigTok, err := testutil.MintToken(testutil.TokenOptions{
		Key: otherKey, Issuer: h.issuer, Audience: []string{h.audience}, Subject: defaultSubject,
	})
	if err != nil {
		t.Fatal(err)
	}
	authCases := []authCase{
		{obs.ReasonMissingToken, ""},
		{obs.ReasonMalformed, "not-a-jwt"},
		{obs.ReasonAlgorithmRejected, h.mint(func(o *testutil.TokenOptions) { o.Algorithm = "none" })},
		{obs.ReasonInvalidSignature, badSigTok},
		{obs.ReasonExpired, h.mint(func(o *testutil.TokenOptions) { o.ExpiresIn = -time.Hour })},
		{obs.ReasonNotYetValid, h.mint(func(o *testutil.TokenOptions) { o.NotBeforeIn = time.Hour })},
		{obs.ReasonIssuerMismatch, h.mint(func(o *testutil.TokenOptions) { o.Issuer = "https://wrong-issuer.example" })},
		{obs.ReasonAudienceMismatch, h.mint(func(o *testutil.TokenOptions) { o.Audience = []string{"https://wrong-aud.example"} })},
		{obs.ReasonInvalidSubject, h.mint(func(o *testutil.TokenOptions) {
			o.Subject = "bad subject"
			o.Extra = map[string]any{"scope": "openid memory:read"}
		})},
	}
	for _, tc := range authCases {
		if tc.token == "" {
			resp, _ := h.callUnauth(t, http.MethodGet, graphPath)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s request = %d, want 401", tc.reason, resp.StatusCode)
			}
			continue
		}
		resp, body := h.call(t, http.MethodGet, graphPath, tc.token, nil, nil)
		if resp.StatusCode != http.StatusUnauthorized || mustJSONField(t, body, "error") != tc.reason {
			t.Errorf("%s request = %d %q, want 401 %s", tc.reason, resp.StatusCode, body, tc.reason)
		}
	}

	// Authz failures.
	if resp, body := h.call(t, http.MethodGet, graphPath, noScope, nil, nil); resp.StatusCode != http.StatusForbidden ||
		mustJSONField(t, body, "error") != obs.ReasonInsufficientScope {
		t.Errorf("insufficient_scope = %d %q", resp.StatusCode, body)
	}
	if resp, body := h.call(t, http.MethodGet, "/v1/default/banks/user:u1/unknown-route", readTok, nil, nil); resp.StatusCode != http.StatusForbidden ||
		mustJSONField(t, body, "error") != obs.ReasonRouteNotAllowed {
		t.Errorf("route_not_allowed = %d %q", resp.StatusCode, body)
	}
	if resp, body := h.call(t, http.MethodGet, "/mcp", readTok, nil, nil); resp.StatusCode != http.StatusForbidden ||
		mustJSONField(t, body, "error") != obs.ReasonPathBlocked {
		t.Errorf("path_blocked = %d %q", resp.StatusCode, body)
	}

	// SSE stream: active_streams goes 1 while open, then back to 0.
	sseReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		h.httpSrv.URL+recallPath+"?sse=1&sse_delay=40ms", nil)
	if err != nil {
		t.Fatal(err)
	}
	sseReq.Header.Set("Authorization", "Bearer "+readTok)
	sseResp, err := h.client.Do(sseReq)
	if err != nil {
		t.Fatalf("start SSE stream: %v", err)
	}
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d", sseResp.StatusCode)
	}
	waitUntil(t, 2*time.Second, func() bool {
		return metricValue(h.scrapeMetrics(t), obs.MetricActiveStreams, nil) == 1
	}, "active_streams never became 1 during SSE stream")
	_, _ = io.ReadAll(sseResp.Body)
	_ = sseResp.Body.Close()
	waitUntil(t, 2*time.Second, func() bool {
		return metricValue(h.scrapeMetrics(t), obs.MetricActiveStreams, nil) == 0
	}, "active_streams never returned to 0 after SSE stream")

	after := h.scrapeMetrics(t)

	// Families present.
	for _, name := range []string{
		obs.MetricRequestsTotal,
		obs.MetricAuthFailures,
		obs.MetricAuthzFailures,
		obs.MetricUpstreamLatency,
		obs.MetricActiveStreams,
		obs.MetricReady,
	} {
		testutil.MustHaveMetric(t, after, name)
	}

	// Auth failure counts per reason.
	for _, tc := range authCases {
		want := metricValue(before, obs.MetricAuthFailures, map[string]string{"reason": tc.reason}) + 1
		if got := metricValue(after, obs.MetricAuthFailures, map[string]string{"reason": tc.reason}); got != want {
			t.Errorf("auth_failures{reason=%q} = %v, want %v", tc.reason, got, want)
		}
	}
	// Authz failure counts.
	for reason, wantDelta := range map[string]float64{
		obs.ReasonInsufficientScope: 1,
		obs.ReasonRouteNotAllowed:   1,
		obs.ReasonPathBlocked:       1,
	} {
		want := metricValue(before, obs.MetricAuthzFailures, map[string]string{"reason": reason}) + wantDelta
		if got := metricValue(after, obs.MetricAuthzFailures, map[string]string{"reason": reason}); got != want {
			t.Errorf("authz_failures{reason=%q} = %v, want %v", reason, got, want)
		}
	}

	// Request counts by method/path_template/status.
	reqDelta := func(method, template, status string) float64 {
		labels := map[string]string{"method": method, "path_template": template, "status": status}
		return metricValue(after, obs.MetricRequestsTotal, labels) - metricValue(before, obs.MetricRequestsTotal, labels)
	}
	if got := reqDelta(http.MethodGet, "/v1/default/banks/{bank_id}/graph", "200"); got != 1 {
		t.Errorf("requests_total{GET,graph,200} delta = %v, want 1", got)
	}
	if got := reqDelta(http.MethodPost, "/v1/default/banks/{bank_id}/memories/recall", "200"); got != 1 {
		t.Errorf("requests_total{POST,recall,200} delta = %v, want 1", got)
	}
	if got := reqDelta(http.MethodGet, obs.RouteBlocked, "403"); got != 1 {
		t.Errorf("requests_total{GET,blocked,403} delta = %v, want 1", got)
	}
	if got := reqDelta(http.MethodGet, obs.RouteDenied, "403"); got != 1 {
		t.Errorf("requests_total{GET,denied,403} delta = %v, want 1", got)
	}
	if got := reqDelta(http.MethodGet, "/v1/default/banks/{bank_id}/graph", "403"); got != 1 {
		t.Errorf("requests_total{GET,graph,403} delta = %v, want 1", got)
	}
	if got := reqDelta(http.MethodGet, obs.RouteUnknown, "401"); got != float64(len(authCases)) {
		t.Errorf("requests_total{GET,unknown,401} delta = %v, want %d", got, len(authCases))
	}

	// Upstream latency histogram counts per status.
	latCount := func(fams []testutil.MetricFamily, status string) float64 {
		return metricValue(fams, obs.MetricUpstreamLatency+"_count", map[string]string{"status": status})
	}
	if got := latCount(after, "401") - latCount(before, "401"); got != float64(len(authCases)) {
		t.Errorf("upstream_latency_seconds_count{status=401} delta = %v, want %d", got, len(authCases))
	}
	if got := latCount(after, "403") - latCount(before, "403"); got != 3 {
		t.Errorf("upstream_latency_seconds_count{status=403} delta = %v, want 3", got)
	}
	if got := latCount(after, "200") - latCount(before, "200"); got < 2 {
		t.Errorf("upstream_latency_seconds_count{status=200} delta = %v, want >= 2", got)
	}
	if got := metricValue(after, obs.MetricReady, nil); got != 1 {
		t.Errorf("hindsight_oidc_ready = %v, want 1", got)
	}
	if got := metricValue(after, obs.MetricActiveStreams, nil); got != 0 {
		t.Errorf("hindsight_oidc_active_streams = %v, want 0", got)
	}

	// path_template values are route patterns or blocked/denied/unknown;
	// concrete bank IDs, user IDs, tokens, and keys never appear as label values.
	allowedTemplates := map[string]bool{
		obs.RouteBlocked: true, obs.RouteDenied: true, obs.RouteUnknown: true,
	}
	for _, r := range config.DefaultRoutes() {
		allowedTemplates[r.Path] = true
	}
	forbidden := []string{
		defaultSubject, "user:u1", "user:u123", testServiceKey, readTok, noScope,
		"Authorization", "unknown-route", "/mcp",
	}
	for _, fam := range after {
		for _, s := range fam.Samples {
			for k, v := range s.Labels {
				if k == obs.LabelPathTemplate && !allowedTemplates[v] {
					t.Errorf("metric %s has non-template path_template label %q", s.Name, v)
				}
				for _, f := range forbidden {
					if strings.Contains(v, f) {
						t.Errorf("metric %s label %s=%q contains forbidden value %q", s.Name, k, v, f)
					}
				}
			}
		}
	}
}

// TC-OBS-04: secret redaction sweep across auth failures, authz failures,
// invalid config, failed reload, upstream errors, and debug-level logs.
func TestTCObs04SecretRedactionSweep(t *testing.T) {
	h := newReadyHarness(t, nil)
	readTok := h.readToken()
	noScope := h.noScopeToken()
	expiredTok := h.mint(func(o *testutil.TokenOptions) { o.ExpiresIn = -time.Hour })
	const (
		badTokenMarker    = "SECRET_MALFORMED_TOKEN_MARKER_OBS04"
		bodyMarker        = "SECRET_BODY_MARKER_OBS04"
		queryMarker       = "SECRET_QUERY_MARKER_OBS04"
		inlineKey         = "sk-inline-reload-SECRET-KEY-OBS04"
		startupInlineKey  = "sk-inline-startup-SECRET-KEY-OBS04"
		upstreamBodyToken = "SECRET_UPSTREAM_BODY_MARKER_OBS04"
	)

	// Auth failures.
	h.callUnauth(t, http.MethodGet, graphPath)
	h.call(t, http.MethodGet, graphPath, badTokenMarker, nil, nil)
	h.call(t, http.MethodGet, graphPath, expiredTok, nil, nil)
	// Authz failures.
	h.call(t, http.MethodGet, graphPath, noScope, nil, nil)
	h.call(t, http.MethodGet, "/mcp", readTok, nil, nil)
	// Valid request carrying body + query markers.
	if resp, _ := h.call(t, http.MethodPost, recallPath+"?marker="+queryMarker, readTok, []byte(`{"q":"`+bodyMarker+`"}`), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("valid request with markers failed: %d", resp.StatusCode)
	}

	// Failed reload whose (invalid) config contains an inline API key.
	badReloadCfg := h.configYAML
	badReloadCfg = replaceLine(badReloadCfg,
		`  api_key_env: "HINDSIGHT_API_KEY"`,
		`  api_key_env: "HINDSIGHT_API_KEY"`+"\n"+`  api_key: "`+inlineKey+`"`)
	badReloadCfg = strings.Replace(badReloadCfg, "authorization: {}", yamlAuthorizationWithRoutes([]config.Route{
		{Methods: []string{"GET"}, Path: "v1/invalid-route", Scope: "memory:read"},
	}), 1)
	h.writeConfigFile(t, badReloadCfg)
	h.sendSIGHUP()
	waitForLogMsgCount(t, h, "configuration reload failed; keeping previous config", 1, 3*time.Second)

	// Invalid-config startup: config.Load error is generic and never echoes
	// the inline key.
	badStartCfg := h.configYAML
	badStartCfg = replaceLine(badStartCfg,
		`  api_key_env: "HINDSIGHT_API_KEY"`,
		`  api_key_env: "HINDSIGHT_API_KEY"`+"\n"+`  api_key: "`+startupInlineKey+`"`)
	badStartCfg = strings.Replace(badStartCfg, "authorization: {}", yamlAuthorizationWithRoutes([]config.Route{
		{Methods: []string{"GET"}, Path: "v1/invalid-route", Scope: "memory:read"},
	}), 1)
	badStartPath := filepath.Join(t.TempDir(), "bad-start.yaml")
	if err := os.WriteFile(badStartPath, []byte(badStartCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgErr := func() error {
		_, err := config.Load(badStartPath)
		return err
	}()
	if cfgErr == nil {
		t.Fatal("config.Load unexpectedly accepted invalid config with inline key")
	}
	for _, secret := range []string{startupInlineKey, inlineKey, testServiceKey, "Authorization"} {
		if strings.Contains(cfgErr.Error(), secret) {
			t.Errorf("config error leaked secret %q: %v", secret, cfgErr)
		}
	}

	// Debug level was active: the generic auth-failure debug line is captured.
	entries, err := h.logs.Entries()
	if err != nil {
		t.Fatalf("log capture is not valid JSON-lines: %v", err)
	}
	sawDebug := false
	for _, e := range entries {
		if e["level"] == "DEBUG" {
			sawDebug = true
			break
		}
	}
	if !sawDebug {
		t.Error("no DEBUG-level log entry captured; debug level was not active")
	}

	// Upstream error (unreachable mock) logs only status + transport cause.
	h2 := newReadyHarness(t, nil)
	readTok2 := h2.readToken()
	h2.hindsight.Close()
	resp2, body2 := h2.call(t, http.MethodGet, graphPath+"?marker="+queryMarker, readTok2, nil, nil)
	if resp2.StatusCode != http.StatusBadGateway || mustJSONField(t, body2, "error") != "upstream_error" {
		t.Errorf("unreachable upstream = %d %q, want 502 upstream_error", resp2.StatusCode, body2)
	}
	h2Entries, err := h2.logs.Entries()
	if err != nil {
		t.Fatalf("h2 log capture invalid: %v", err)
	}
	sawProxyError := false
	for _, e := range h2Entries {
		if msg, _ := e["msg"].(string); strings.HasPrefix(msg, "proxy:") {
			sawProxyError = true
		}
	}
	if !sawProxyError {
		t.Error("expected a proxy upstream-error log line")
	}

	// Upstream response body content (status passthrough) is never logged.
	h3 := newReadyHarness(t, nil)
	h3.hindsight.SetResponse(testutil.ResponseBehavior{
		Status: http.StatusInternalServerError,
		JSON:   map[string]any{"detail": upstreamBodyToken},
	})
	readTok3 := h3.readToken()
	resp3, body3 := h3.call(t, http.MethodGet, graphPath, readTok3, nil, nil)
	if resp3.StatusCode != http.StatusInternalServerError || !strings.Contains(body3, upstreamBodyToken) {
		t.Errorf("upstream 500 passthrough = %d %q", resp3.StatusCode, body3)
	}

	// Sweep all captured logs.
	for name, capture := range map[string]*testutil.LogCapture{"h": h.logs, "h2": h2.logs, "h3": h3.logs} {
		all := capture.String()
		for _, secret := range []string{
			readTok, noScope, expiredTok, readTok2, readTok3,
			testServiceKey, inlineKey, startupInlineKey,
			bodyMarker, queryMarker, upstreamBodyToken,
			badTokenMarker, "Authorization", "Bearer ",
		} {
			if strings.Contains(all, secret) {
				t.Errorf("%s logs contain forbidden value %q", name, secret)
			}
		}
	}

	// Sweep metric exposition (labels) for secrets.
	for name, hh := range map[string]*harness{"h": h, "h2": h2, "h3": h3} {
		resp, text := hh.callUnauth(t, http.MethodGet, "/metrics")
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s /metrics = %d", name, resp.StatusCode)
			continue
		}
		for _, secret := range []string{
			readTok, noScope, expiredTok, readTok2, readTok3,
			testServiceKey, inlineKey, startupInlineKey,
			bodyMarker, queryMarker, upstreamBodyToken,
			badTokenMarker, "Authorization", "Bearer ",
		} {
			if strings.Contains(text, secret) {
				t.Errorf("%s metrics contain forbidden value %q", name, secret)
			}
		}
	}
}
