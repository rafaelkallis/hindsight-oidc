package server_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rafaelkallis/hindsight-oidc/internal/obs"
	"github.com/rafaelkallis/hindsight-oidc/internal/testutil"
)

func assert401(t *testing.T, resp *http.Response, body, reason string) {
	t.Helper()
	assertJSONError(t, resp, body, reason, http.StatusUnauthorized)
	assertHeaderValues(t, resp.Header, "WWW-Authenticate", []string{"Bearer"})
}

// TC-AUTH-01: valid JWT is accepted and forwarded.
func TestTCAuth01ValidTokenAccepted(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.readToken()

	resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%q, want 200", resp.StatusCode, body)
	}
	recs := h.hindsight.WaitForRequests(1, time.Second)
	if len(recs) != 1 {
		t.Fatalf("upstream calls = %d, want 1", len(recs))
	}
	if recs[0].Method != http.MethodGet || recs[0].Path != graphPath {
		t.Errorf("upstream saw %s %s, want GET %s", recs[0].Method, recs[0].Path, graphPath)
	}
}

// TC-AUTH-02: missing Authorization header.
func TestTCAuth02MissingAuthorization(t *testing.T) {
	h := newReadyHarness(t, nil)
	baseline := len(h.accessEntries())

	resp, body := h.callUnauth(t, http.MethodGet, graphPath)
	assert401(t, resp, body, obs.ReasonMissingToken)
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times on missing token, want 0", n)
	}
	if got := h.authFailureCount(t, obs.ReasonMissingToken); got != 1 {
		t.Errorf("auth_failures{missing_token} = %v, want 1", got)
	}
	entry := h.waitOneAccess(t, baseline)
	if entry["reason"] != obs.ReasonMissingToken {
		t.Errorf("access reason = %v, want missing_token", entry["reason"])
	}
}

// TC-AUTH-03: malformed Authorization schemes/tokens; lowercase bearer works.
func TestTCAuth03MalformedAuthorization(t *testing.T) {
	h := newReadyHarness(t, nil)
	valid := h.readToken()

	cases := []struct {
		name   string
		header http.Header
	}{
		{"basic scheme", http.Header{"Authorization": {"Basic dXNlcjpwYXNz"}}},
		{"bearer without token", http.Header{"Authorization": {"Bearer"}}},
		{"bearer with only spaces", http.Header{"Authorization": {"Bearer   "}}},
		{"not a jwt", http.Header{"Authorization": {"Bearer not-a-jwt"}}},
		{"two authorization headers", http.Header{"Authorization": {"Bearer " + valid, "Bearer " + valid}}},
		{"token with inner whitespace", http.Header{"Authorization": {"Bearer abc def"}}},
		{"empty scheme value", http.Header{"Authorization": {""}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := h.request(t, t.Context(), http.MethodGet, graphPath, nil, tc.header)
			defer resp.Body.Close()
			raw := readAllString(t, resp.Body)
			assert401(t, resp, raw, obs.ReasonMalformed)
			if n := h.hindsight.RecordedCount(); n != 0 {
				t.Fatalf("upstream called %d times on malformed auth, want 0", n)
			}
		})
	}
	if got := h.authFailureCount(t, obs.ReasonMalformed); got != float64(len(cases)) {
		t.Errorf("auth_failures{malformed} = %v, want %d", got, len(cases))
	}

	t.Run("lowercase bearer accepted", func(t *testing.T) {
		resp := h.request(t, t.Context(), http.MethodGet, graphPath, nil, http.Header{
			"Authorization": {"bearer " + valid},
		})
		defer resp.Body.Close()
		raw := readAllString(t, resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d body=%q, want 200", resp.StatusCode, raw)
		}
		if n := h.hindsight.RecordedCount(); n != 1 {
			t.Fatalf("upstream calls = %d, want 1", n)
		}
	})
}

// TC-AUTH-04: invalid signature (unknown kid and real kid with wrong key).
func TestTCAuth04InvalidSignature(t *testing.T) {
	h := newReadyHarness(t, nil)
	untrusted := testutil.MustNewRSAKeyPair()
	realKey, err := h.oidcMock.SigningKey("")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		opts testutil.TokenOptions
	}{
		{
			"unknown kid",
			testutil.TokenOptions{
				Key:      untrusted,
				Issuer:   h.issuer,
				Audience: []string{h.audience},
				Subject:  defaultSubject,
				Extra:    map[string]any{"scope": "openid memory:read"},
			},
		},
		{
			"real kid wrong key",
			testutil.TokenOptions{
				Key:      untrusted,
				KeyID:    realKey.KID,
				Issuer:   h.issuer,
				Audience: []string{h.audience},
				Subject:  defaultSubject,
				Extra:    map[string]any{"scope": "openid memory:read"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := testutil.MustMintToken(tc.opts)
			resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
			assert401(t, resp, body, obs.ReasonInvalidSignature)
		})
	}
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times on invalid signatures, want 0", n)
	}
	if got := h.authFailureCount(t, obs.ReasonInvalidSignature); got != 2 {
		t.Errorf("auth_failures{invalid_signature} = %v, want 2", got)
	}
}

// TC-AUTH-05/06/07: exp/nbf handling including clock-skew boundaries.
func TestTCAuth05To07TimeClaims(t *testing.T) {
	h := newReadyHarness(t, nil)
	mintRead := func(mutate func(*testutil.TokenOptions)) string {
		return h.mint(func(o *testutil.TokenOptions) {
			o.Extra = map[string]any{"scope": "openid memory:read"}
			mutate(o)
		})
	}

	t.Run("expired by 60s (TC-AUTH-05)", func(t *testing.T) {
		tok := mintRead(func(o *testutil.TokenOptions) { o.ExpiresIn = -60 * time.Second })
		resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
		assert401(t, resp, body, obs.ReasonExpired)
	})
	t.Run("not yet valid by 60s (TC-AUTH-06)", func(t *testing.T) {
		tok := mintRead(func(o *testutil.TokenOptions) { o.NotBeforeIn = 60 * time.Second })
		resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
		assert401(t, resp, body, obs.ReasonNotYetValid)
	})
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times on expired/nbf rejects, want 0", n)
	}

	t.Run("clock-skew boundaries (TC-AUTH-07)", func(t *testing.T) {
		expired20 := mintRead(func(o *testutil.TokenOptions) { o.ExpiresIn = -20 * time.Second })
		resp, body := h.call(t, http.MethodGet, graphPath, expired20, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("exp=-20s status = %d body=%q, want 200 (inside 30s skew)", resp.StatusCode, body)
		}

		expired40 := mintRead(func(o *testutil.TokenOptions) { o.ExpiresIn = -40 * time.Second })
		resp, body = h.call(t, http.MethodGet, graphPath, expired40, nil, nil)
		assert401(t, resp, body, obs.ReasonExpired)

		nbf20 := mintRead(func(o *testutil.TokenOptions) { o.NotBeforeIn = 20 * time.Second })
		resp, body = h.call(t, http.MethodGet, graphPath, nbf20, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("nbf=+20s status = %d body=%q, want 200 (inside 30s skew)", resp.StatusCode, body)
		}

		nbf40 := mintRead(func(o *testutil.TokenOptions) { o.NotBeforeIn = 40 * time.Second })
		resp, body = h.call(t, http.MethodGet, graphPath, nbf40, nil, nil)
		assert401(t, resp, body, obs.ReasonNotYetValid)
	})
}

// TC-AUTH-08: issuer mismatch.
func TestTCAuth08IssuerMismatch(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.mint(func(o *testutil.TokenOptions) {
		o.Issuer = "https://id.example.invalid"
		o.Extra = map[string]any{"scope": "openid memory:read"}
	})
	resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
	assert401(t, resp, body, obs.ReasonIssuerMismatch)
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times, want 0", n)
	}
	if got := h.authFailureCount(t, obs.ReasonIssuerMismatch); got != 1 {
		t.Errorf("auth_failures{issuer_mismatch} = %v, want 1", got)
	}
}

// TC-AUTH-09: audience validation variants.
func TestTCAuth09AudienceValidation(t *testing.T) {
	h := newReadyHarness(t, nil)
	mintAud := func(aud []string) string {
		return h.mint(func(o *testutil.TokenOptions) {
			o.Audience = aud
			o.Extra = map[string]any{"scope": "openid memory:read"}
		})
	}

	rejected := []struct {
		name string
		aud  []string
	}{
		{"wrong single", []string{"https://inference.logarithmus.ch"}},
		{"missing", nil},
		{"wrong array", []string{"https://inference.logarithmus.ch"}},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			tok := mintAud(tc.aud)
			resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
			assert401(t, resp, body, obs.ReasonAudienceMismatch)
		})
	}
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times on audience rejects, want 0", n)
	}

	t.Run("array containing configured audience accepted", func(t *testing.T) {
		tok := mintAud([]string{"https://other.example", h.audience})
		resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d body=%q, want 200", resp.StatusCode, body)
		}
	})
	if got := h.authFailureCount(t, obs.ReasonAudienceMismatch); got != float64(len(rejected)) {
		t.Errorf("auth_failures{audience_mismatch} = %v, want %d", got, len(rejected))
	}
}

// TC-AUTH-10: algorithm confusion attempts are rejected.
func TestTCAuth10AlgorithmConfusion(t *testing.T) {
	h := newReadyHarness(t, nil)
	key, err := h.oidcMock.SigningKey("")
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := key.PublicDER()
	if err != nil {
		t.Fatal(err)
	}

	tokens := []struct {
		name string
		opts testutil.TokenOptions
	}{
		{
			"HS256 with RSA public key bytes",
			testutil.TokenOptions{
				Key:        key,
				Algorithm:  "HS256",
				HMACSecret: pubDER,
				Issuer:     h.issuer,
				Audience:   []string{h.audience},
				Subject:    defaultSubject,
				Extra:      map[string]any{"scope": "openid memory:read"},
			},
		},
		{
			"alg none",
			testutil.TokenOptions{
				Key:       nil,
				Algorithm: "none",
				Issuer:    h.issuer,
				Audience:  []string{h.audience},
				Subject:   defaultSubject,
				Extra:     map[string]any{"scope": "openid memory:read"},
			},
		},
		{
			"RS512",
			testutil.TokenOptions{
				Key:       key,
				Algorithm: "RS512",
				Issuer:    h.issuer,
				Audience:  []string{h.audience},
				Subject:   defaultSubject,
				Extra:     map[string]any{"scope": "openid memory:read"},
			},
		},
	}
	for _, tc := range tokens {
		t.Run(tc.name, func(t *testing.T) {
			tok := testutil.MustMintToken(tc.opts)
			resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
			assert401(t, resp, body, obs.ReasonAlgorithmRejected)
		})
	}
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times on alg-confusion tokens, want 0", n)
	}
	if got := h.authFailureCount(t, obs.ReasonAlgorithmRejected); got != float64(len(tokens)) {
		t.Errorf("auth_failures{algorithm_rejected} = %v, want %d", got, len(tokens))
	}
}

// TC-AUTH-11: JWKS caching avoids repeated fetches.
func TestTCAuth11JWKSCaching(t *testing.T) {
	h := newReadyHarness(t, nil)
	before := h.oidcMock.Requests.Count()
	if before != 1 {
		t.Fatalf("initial JWKS fetch count = %d, want 1", before)
	}
	tok := h.readToken()
	for i := 0; i < 20; i++ {
		resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d status = %d body=%q", i, resp.StatusCode, body)
		}
	}
	if got := h.oidcMock.Requests.Count() - before; got != 0 {
		t.Fatalf("JWKS fetched %d extra times within refresh interval, want 0", got)
	}
	if n := h.hindsight.RecordedCount(); n != 20 {
		t.Fatalf("upstream calls = %d, want 20", n)
	}
}

// TC-AUTH-12: unknown kid triggers on-demand refresh after cooldown.
func TestTCAuth12UnknownKidRefresh(t *testing.T) {
	h := newReadyHarness(t, func(cfg string) string {
		return strings.Replace(cfg, `jwks_min_refresh_cooldown: "10s"`, `jwks_min_refresh_cooldown: "40ms"`, 1)
	})
	before := h.oidcMock.Requests.Count()

	oldKey, err := h.oidcMock.SigningKey("")
	if err != nil {
		t.Fatal(err)
	}
	newKey := testutil.MustNewRSAKeyPair()
	h.oidcMock.Keys().Rotate(oldKey.KID, newKey)

	time.Sleep(80 * time.Millisecond) // pass the cooldown

	tok := h.mint(func(o *testutil.TokenOptions) {
		o.Key = newKey
		o.Extra = map[string]any{"scope": "openid memory:read"}
	})
	resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("new-kid token status = %d body=%q, want 200", resp.StatusCode, body)
	}
	if got := h.oidcMock.Requests.Count() - before; got != 1 {
		t.Fatalf("on-demand refresh fetches = %d, want 1", got)
	}
	if n := h.hindsight.RecordedCount(); n != 1 {
		t.Fatalf("upstream calls = %d, want 1", n)
	}
}

// TC-AUTH-13: JWKS refresh cooldown prevents a refresh storm.
func TestTCAuth13RefreshCooldownStorm(t *testing.T) {
	h := newReadyHarness(t, nil)
	before := h.oidcMock.Requests.Count()

	bogus := testutil.MustNewRSAKeyPair()
	opts := testutil.TokenOptions{
		Key:      bogus,
		Issuer:   h.issuer,
		Audience: []string{h.audience},
		Subject:  defaultSubject,
		Extra:    map[string]any{"scope": "openid memory:read"},
	}
	tok := testutil.MustMintToken(opts)
	for i := 0; i < 20; i++ {
		resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
		assert401(t, resp, body, obs.ReasonInvalidSignature)
	}
	if delta := h.oidcMock.Requests.Count() - before; delta > 1 {
		t.Fatalf("unknown-kid storm triggered %d JWKS refreshes within cooldown, want at most 1", delta)
	}
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times, want 0", n)
	}
}

// TC-AUTH-14: JWKS outage at startup.
func TestTCAuth14JWKSOutageAtStartup(t *testing.T) {
	h := newHarness(t,
		func(cfg string) string {
			return strings.Replace(cfg, `jwks_refresh_interval: "15m"`, `jwks_refresh_interval: "100ms"`, 1)
		},
		func(h *harness) {
			h.oidcMock.SetFault(testutil.FaultJWKS500)
		},
	)

	// /healthz always 200.
	resp, body := h.callUnauth(t, http.MethodGet, "/healthz")
	if resp.StatusCode != http.StatusOK || body != `{"status":"ok"}` {
		t.Fatalf("/healthz = %d %q, want 200 ok", resp.StatusCode, body)
	}
	// Wait for the validator to have attempted JWKS fetches.
	waitUntil(t, 2*time.Second, func() bool { return h.oidcMock.Requests.Count() >= 1 }, "JWKS fetch attempted")
	resp, body = h.callUnauth(t, http.MethodGet, "/readyz")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d body=%q, want 503", resp.StatusCode, body)
	}
	if got := metricValue(h.scrapeMetrics(t), obs.MetricReady, nil); got != 0 {
		t.Errorf("hindsight_oidc_ready = %v during startup outage, want 0", got)
	}

	tok := h.readToken()
	resp, body = h.call(t, http.MethodGet, graphPath, tok, nil, nil)
	assert401(t, resp, body, obs.ReasonJWKSUnavailable)
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times during startup outage, want 0", n)
	}
	if got := h.authFailureCount(t, obs.ReasonJWKSUnavailable); got != 1 {
		t.Errorf("auth_failures{jwks_unavailable} = %v, want 1", got)
	}
	if !strings.Contains(h.logs.String(), "jwks refresh failed") {
		t.Errorf("expected jwks refresh failure logged, got:\n%s", h.logs.String())
	}

	// Recover.
	h.oidcMock.SetFault(testutil.FaultNone)
	h.waitReady()
	resp, body = h.call(t, http.MethodGet, "/readyz", "", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/readyz after recovery = %d %q, want 200", resp.StatusCode, body)
	}
	waitUntil(t, 2*time.Second, func() bool {
		return metricValue(h.scrapeMetrics(t), obs.MetricReady, nil) == 1
	}, "ready gauge to flip to 1")
	resp, body = h.call(t, http.MethodGet, graphPath, tok, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("token after recovery status = %d body=%q, want 200", resp.StatusCode, body)
	}
	if n := h.hindsight.RecordedCount(); n != 1 {
		t.Fatalf("upstream calls after recovery = %d, want 1", n)
	}
}

// TC-AUTH-15: JWKS outage at runtime retains cache and recovers.
func TestTCAuth15RuntimeOutageRetainsCacheAndRecovers(t *testing.T) {
	h := newReadyHarness(t, func(cfg string) string {
		cfg = strings.Replace(cfg, `jwks_refresh_interval: "15m"`, `jwks_refresh_interval: "80ms"`, 1)
		cfg = strings.Replace(cfg, `jwks_min_refresh_cooldown: "10s"`, `jwks_min_refresh_cooldown: "30ms"`, 1)
		return cfg
	})
	initialFetches := h.oidcMock.Requests.Count()
	oldKey, err := h.oidcMock.SigningKey("")
	if err != nil {
		t.Fatal(err)
	}
	oldTok := h.readToken()
	resp, body := h.call(t, http.MethodGet, graphPath, oldTok, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pre-outage token status = %d body=%q", resp.StatusCode, body)
	}
	upstreamBefore := h.hindsight.RecordedCount()

	// Simulate a JWKS outage. Background refreshes keep failing.
	h.oidcMock.SetFault(testutil.FaultJWKS500)
	waitUntil(t, 4*time.Second, func() bool {
		return h.oidcMock.Requests.Count() >= initialFetches+2
	}, "failed background JWKS refresh attempts")
	if !strings.Contains(h.logs.String(), "keeping previously cached keys") {
		t.Errorf("expected refresh failure log retaining cached keys, logs:\n%s", h.logs.String())
	}

	// Cached-key token still validates during the outage.
	resp, body = h.call(t, http.MethodGet, graphPath, oldTok, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cached-key token rejected during outage: %d %q", resp.StatusCode, body)
	}
	if n := h.hindsight.RecordedCount(); n != upstreamBefore+1 {
		t.Fatalf("upstream calls during outage = %d, want %d", n, upstreamBefore+1)
	}
	// Readiness stays green.
	resp, body = h.call(t, http.MethodGet, "/readyz", "", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/readyz during outage = %d %q, want 200", resp.StatusCode, body)
	}
	// Unknown kid returns 401 without crashing.
	bogus := testutil.MustNewRSAKeyPair()
	unknownTok := testutil.MustMintToken(testutil.TokenOptions{
		Key:      bogus,
		Issuer:   h.issuer,
		Audience: []string{h.audience},
		Subject:  defaultSubject,
		Extra:    map[string]any{"scope": "openid memory:read"},
	})
	resp, body = h.call(t, http.MethodGet, graphPath, unknownTok, nil, nil)
	assert401(t, resp, body, obs.ReasonInvalidSignature)
	if n := h.hindsight.RecordedCount(); n != upstreamBefore+1 {
		t.Fatalf("unknown-kid token reached upstream during outage")
	}

	// Recover with a key rotation to a new kid.
	h.oidcMock.SetFault(testutil.FaultNone)
	newKey := testutil.MustNewRSAKeyPair()
	h.oidcMock.Keys().Rotate(oldKey.KID, newKey)
	newTok := testutil.MustMintToken(testutil.TokenOptions{
		Key:      newKey,
		Issuer:   h.issuer,
		Audience: []string{h.audience},
		Subject:  defaultSubject,
		Extra:    map[string]any{"scope": "openid memory:read"},
	})

	var lastStatus int
	var lastBody string
	waitUntil(t, 3*time.Second, func() bool {
		resp, body := h.call(t, http.MethodGet, graphPath, newTok, nil, nil)
		lastStatus, lastBody = resp.StatusCode, body
		return resp.StatusCode == http.StatusOK
	}, "new-kid token accepted after recovery")
	if lastStatus != http.StatusOK {
		// waitUntil fatal already reported; this is defensive.
		t.Fatalf("new-kid token status=%d body=%q", lastStatus, lastBody)
	}
	resp, body = h.call(t, http.MethodGet, "/readyz", "", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/readyz after recovery = %d %q", resp.StatusCode, body)
	}
}

// TC-AUTH-16: missing/invalid sub claim values are rejected as invalid_subject.
func TestTCAuth16InvalidSubject(t *testing.T) {
	h := newReadyHarness(t, nil)
	readScope := "openid memory:read"

	rejected := []struct {
		name string
		mint func() string
	}{
		{
			"missing sub",
			func() string {
				return h.mint(func(o *testutil.TokenOptions) {
					o.Subject = ""
					o.Extra = map[string]any{"scope": readScope}
				})
			},
		},
		{
			"empty sub",
			func() string {
				return h.mint(func(o *testutil.TokenOptions) {
					o.Extra = map[string]any{"sub": "", "scope": readScope}
				})
			},
		},
		{
			"numeric sub",
			func() string {
				return h.mint(func(o *testutil.TokenOptions) {
					o.Extra = map[string]any{"sub": 123, "scope": readScope}
				})
			},
		},
		{
			"sub with CRLF",
			func() string {
				return h.mint(func(o *testutil.TokenOptions) {
					o.Extra = map[string]any{"sub": "bad\r\nInjected: yes", "scope": readScope}
				})
			},
		},
		{
			"sub with space",
			func() string {
				return h.mint(func(o *testutil.TokenOptions) {
					o.Extra = map[string]any{"sub": "bad subject", "scope": readScope}
				})
			},
		},
		{
			"sub with tab",
			func() string {
				return h.mint(func(o *testutil.TokenOptions) {
					o.Extra = map[string]any{"sub": "bad\tsubject", "scope": readScope}
				})
			},
		},
		{
			"sub too long",
			func() string {
				return h.mint(func(o *testutil.TokenOptions) {
					o.Extra = map[string]any{"sub": strings.Repeat("a", 257), "scope": readScope}
				})
			},
		},
	}

	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			tok := tc.mint()
			resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
			assert401(t, resp, body, obs.ReasonInvalidSubject)
		})
	}
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times for invalid subjects, want 0", n)
	}
	if got := h.authFailureCount(t, obs.ReasonInvalidSubject); got != float64(len(rejected)) {
		t.Errorf("auth_failures{invalid_subject} = %v, want %d", got, len(rejected))
	}

	t.Run("256-byte visible ASCII subject accepted", func(t *testing.T) {
		sub := strings.Repeat("b", 256)
		tok := h.mint(func(o *testutil.TokenOptions) {
			o.Extra = map[string]any{"sub": sub, "scope": readScope}
		})
		resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d body=%q, want 200", resp.StatusCode, body)
		}
		recs := h.hindsight.WaitForRequests(1, time.Second)
		if vals := recs[0].HeaderValues("X-User-Id"); len(vals) != 1 || vals[0] != sub {
			t.Errorf("upstream x-user-id not the 256-byte subject: %v", vals)
		}
	})
}

// TC-AUTH-17: the client JWT never reaches the upstream Authorization header.
func TestTCAuth17UpstreamAuthHeaderNeverLeaksJWT(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.readToken()

	resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%q", resp.StatusCode, body)
	}
	recs := h.hindsight.WaitForRequests(1, time.Second)
	if len(recs) != 1 {
		t.Fatalf("upstream calls = %d, want 1", len(recs))
	}
	assertHeaderValues(t, recs[0].Header, "Authorization", []string{"Bearer " + testServiceKey})
	for name, values := range recs[0].Header {
		for _, v := range values {
			if strings.Contains(v, tok) {
				t.Errorf("upstream header %s leaks the client JWT", name)
			}
		}
	}
}
