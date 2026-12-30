package server_test

import (
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rafaelkallis/hindsight-oidc/internal/testutil"
)

func (h *harness) upstreamRecord(t *testing.T, nth int) testutil.RecordedRequest {
	t.Helper()
	if nth < 1 {
		nth = 1
	}
	recs := h.hindsight.WaitForRequests(nth, 2*time.Second)
	if len(recs) < nth {
		t.Fatalf("upstream recorded %d requests, want at least %d", len(recs), nth)
	}
	return recs[nth-1]
}

// TC-HDR-01: client x-user-id is stripped and replaced from sub.
func TestTCHdr01ClientUserIDReplaced(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.mint(func(o *testutil.TokenOptions) {
		o.Subject = "user-123"
		o.Extra = map[string]any{"scope": "openid memory:read"}
	})

	resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, headerMap("x-user-id", "spoofed-admin"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%q", resp.StatusCode, body)
	}
	rec := h.upstreamRecord(t, 1)
	if rec.UserIDCount != 1 {
		t.Errorf("upstream x-user-id count = %d, want 1", rec.UserIDCount)
	}
	assertHeaderValues(t, rec.Header, "X-User-Id", []string{"user-123"})
	for name, values := range rec.Header {
		for _, v := range values {
			if strings.Contains(v, "spoofed-admin") {
				t.Errorf("upstream header %s contains spoofed value %q", name, v)
			}
		}
	}
}

// TC-HDR-02: duplicate and mixed-case x-user-id variants are all stripped.
func TestTCHdr02DuplicateAndMixedCaseUserID(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.mint(func(o *testutil.TokenOptions) {
		o.Subject = "u-9"
		o.Extra = map[string]any{"scope": "openid memory:read"}
	})

	headers := http.Header{
		"x-user-id": {"a", "b"},
		"X-USER-ID": {"d"},
		"X-User-Id": {"c"},
		"X-Other":   {"keep"},
	}
	resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%q", resp.StatusCode, body)
	}
	rec := h.upstreamRecord(t, 1)
	if rec.UserIDCount != 1 || rec.DuplicateUserID {
		t.Errorf("upstream x-user-id count=%d duplicate=%v, want 1/false", rec.UserIDCount, rec.DuplicateUserID)
	}
	assertHeaderValues(t, rec.Header, "X-User-Id", []string{"u-9"})
	assertHeaderValues(t, rec.Header, "X-Other", []string{"keep"})
}

// TC-HDR-03: x-hindsight-* headers are stripped case-insensitively; custom
// configured strip prefixes are honored.
func TestTCHdr03StripPrefixes(t *testing.T) {
	t.Run("default prefix", func(t *testing.T) {
		h := newReadyHarness(t, nil)
		headers := headerMap(
			"x-hindsight-api-key", "fake",
			"x-hindsight-user-id", "fake",
			"X-Hindsight-Foo", "bar",
			"x-hindsight-tenant", "other",
			"X-Keep", "yes",
		)
		resp, body := h.call(t, http.MethodGet, graphPath, h.readToken(), nil, headers)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d body=%q", resp.StatusCode, body)
		}
		rec := h.upstreamRecord(t, 1)
		for name, values := range rec.Header {
			if strings.HasPrefix(strings.ToLower(name), "x-hindsight-") {
				t.Errorf("sensitive header %s=%v reached upstream", name, values)
			}
		}
		// Client-supplied identity headers must not confuse the injected value.
		assertHeaderValues(t, rec.Header, "X-User-Id", []string{defaultSubject})
		assertHeaderValues(t, rec.Header, "X-Keep", []string{"yes"})
	})

	t.Run("custom configured prefix", func(t *testing.T) {
		h := newReadyHarness(t, func(cfg string) string {
			return strings.Replace(cfg,
				`strip_prefixes: ["x-hindsight-"]`,
				`strip_prefixes: ["x-zeta-", "x-hindsight-"]`, 1)
		})
		headers := headerMap(
			"X-Zeta-Secret", "top-secret",
			"x-zeta-other", "nope",
			"x-zeta", "no-dash-kept",
		)
		resp, body := h.call(t, http.MethodGet, graphPath, h.readToken(), nil, headers)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d body=%q", resp.StatusCode, body)
		}
		rec := h.upstreamRecord(t, 1)
		for name := range rec.Header {
			lower := strings.ToLower(name)
			if strings.HasPrefix(lower, "x-zeta-") {
				t.Errorf("header %s should have been stripped", name)
			}
		}
		assertHeaderValues(t, rec.Header, "X-Zeta", []string{"no-dash-kept"})
	})
}

// TC-HDR-04: Authorization is replaced with the service key and the client
// JWT never leaks upstream.
func TestTCHdr04AuthorizationReplaced(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.readToken()

	resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%q", resp.StatusCode, body)
	}
	rec := h.upstreamRecord(t, 1)
	assertHeaderValues(t, rec.Header, "Authorization", []string{"Bearer " + testServiceKey})
	for name, values := range rec.Header {
		for _, v := range values {
			if strings.Contains(v, tok) {
				t.Errorf("upstream header %s leaks the client JWT", name)
			}
		}
	}

	// Duplicate Authorization headers cannot pass authentication at all.
	dupHeaders := http.Header{"Authorization": {"Bearer " + tok, "Bearer " + tok}}
	resp2, body2 := h.call(t, http.MethodGet, graphPath, "", nil, dupHeaders)
	assert401(t, resp2, body2, "malformed")
	if n := h.hindsight.RecordedCount(); n != 1 {
		t.Fatalf("duplicate Authorization reached upstream (count=%d)", n)
	}
}

// TC-HDR-05: trace id preserved from incoming headers (cases A-D).
func TestTCHdr05TraceIDPreserved(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.readToken()

	cases := []struct {
		name    string
		headers http.Header
		want    string
	}{
		{
			"case A x-trace-id",
			headerMap("x-trace-id", "trace-abc-123"),
			"trace-abc-123",
		},
		{
			"case B x-request-id fallback",
			headerMap("x-request-id", "req-77"),
			"req-77",
		},
		{
			"case C traceparent extraction",
			headerMap("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
			"4bf92f3577b34da6a3ce929d0e0e4736",
		},
		{
			"case D invalid x-trace-id whitespace skipped",
			headerMap("x-trace-id", "bad trace", "x-request-id", "req-77"),
			"req-77",
		},
		{
			"case D invalid x-trace-id too long skipped",
			headerMap("x-trace-id", strings.Repeat("a", 129), "x-request-id", "req-78"),
			"req-78",
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, tc.headers)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d body=%q", resp.StatusCode, body)
			}
			rec := h.upstreamRecord(t, i+1)
			assertHeaderValues(t, rec.Header, "X-Trace-Id", []string{tc.want})
			assertHeaderValues(t, resp.Header, "X-Trace-Id", []string{tc.want})
		})
	}
}

// TC-HDR-06: a UUIDv4 trace id is generated when absent, echoed, and logged.
func TestTCHdr06TraceIDGenerated(t *testing.T) {
	h := newReadyHarness(t, nil)
	baseline := len(h.accessEntries())
	uuidRe := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

	resp, body := h.call(t, http.MethodGet, graphPath, h.readToken(), nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%q", resp.StatusCode, body)
	}
	respTrace := resp.Header.Values("X-Trace-Id")
	if len(respTrace) != 1 {
		t.Fatalf("response x-trace-id = %v, want exactly one value", respTrace)
	}
	traceID := respTrace[0]
	if !uuidRe.MatchString(traceID) {
		t.Fatalf("generated trace id %q is not a UUIDv4", traceID)
	}
	rec := h.upstreamRecord(t, 1)
	assertHeaderValues(t, rec.Header, "X-Trace-Id", []string{traceID})

	entry := h.waitOneAccess(t, baseline)
	if got := entry["trace_id"]; got != traceID {
		t.Errorf("access log trace_id = %v, want %q", got, traceID)
	}
}

// TC-HDR-07: benign headers, body, and query are preserved.
func TestTCHdr07BenignHeadersBodyQueryPreserved(t *testing.T) {
	h := newReadyHarness(t, nil)
	query := "?k=v&x=1%202&empty="
	body := []byte(`{"b":1,"a":2}`)
	headers := headerMap(
		"Content-Type", "application/json",
		"Accept", "application/json",
		"X-Client-Version", "2",
	)

	resp, respBody := h.call(t, http.MethodPost, recallPath+query, h.readToken(), body, headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%q", resp.StatusCode, respBody)
	}
	rec := h.upstreamRecord(t, 1)
	if got := string(rec.Body); got != string(body) {
		t.Errorf("upstream body = %q, want byte-identical %q", got, body)
	}
	if rec.ContentLength != int64(len(body)) {
		t.Errorf("upstream Content-Length = %d, want %d", rec.ContentLength, len(body))
	}
	if want := recallPath + query; rec.Path != want {
		t.Errorf("upstream path+query = %q, want %q", rec.Path, want)
	}
	for k, want := range map[string]string{
		"Content-Type":     "application/json",
		"Accept":           "application/json",
		"X-Client-Version": "2",
	} {
		assertHeaderValues(t, rec.Header, k, []string{want})
	}
}

// TC-HDR-08: configurable header names are honored; old names are not
// specially trusted.
func TestTCHdr08ConfigurableHeaderNames(t *testing.T) {
	h := newReadyHarness(t, func(cfg string) string {
		cfg = strings.Replace(cfg, `user_id_header: "x-user-id"`, `user_id_header: "x-memory-user"`, 1)
		cfg = strings.Replace(cfg, `trace_id_header: "x-trace-id"`, `trace_id_header: "x-memory-trace"`, 1)
		return cfg
	})
	headers := headerMap(
		"x-user-id", "old-user-spoof",
		"x-memory-user", "forged-memory-user",
		"x-trace-id", "trace-old-name",
	)

	resp, body := h.call(t, http.MethodGet, graphPath, h.readToken(), nil, headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%q", resp.StatusCode, body)
	}
	rec := h.upstreamRecord(t, 1)

	// Exactly one configured identity header with the verified subject.
	assertHeaderValues(t, rec.Header, "X-Memory-User", []string{defaultSubject})
	// No default x-user-id injection; the client-supplied old value is merely
	// an ordinary header (never trusted, never replaced with sub).
	if vals := rec.Header.Values("X-User-Id"); len(vals) > 1 {
		t.Errorf("upstream x-user-id = %v, want at most the client's ordinary value", vals)
	} else if len(vals) == 1 && vals[0] == defaultSubject {
		t.Errorf("companion injected default x-user-id despite custom header config")
	}
	for name, values := range rec.Header {
		for _, v := range values {
			if v == "forged-memory-user" {
				t.Errorf("forged x-memory-user reached upstream via %s", name)
			}
		}
	}

	// Trace id uses the configured output header on upstream and response.
	assertHeaderValues(t, rec.Header, "X-Memory-Trace", []string{"trace-old-name"})
	assertHeaderValues(t, resp.Header, "X-Memory-Trace", []string{"trace-old-name"})
	if vals := resp.Header.Values("X-Trace-Id"); len(vals) != 0 {
		t.Errorf("response leaked default x-trace-id despite custom trace header config: %v", vals)
	}
}

// TC-HDR-09: response headers are clean; trace header present exactly once.
func TestTCHdr09ResponseHeadersClean(t *testing.T) {
	h := newReadyHarness(t, nil)
	// Upstream attempts to inject a conflicting trace id; the companion's
	// resolved id must win, exactly once.
	h.hindsight.SetResponse(testutil.ResponseBehavior{
		JSON:    map[string]any{"status": "ok"},
		Headers: map[string]string{"X-Trace-Id": "upstream-spoof"},
	})

	headers := headerMap(
		"x-user-id", "spoofed-admin",
		"x-hindsight-foo", "bar",
		"x-trace-id", "trace-me",
	)
	resp, body := h.call(t, http.MethodGet, graphPath, h.readToken(), nil, headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%q", resp.StatusCode, body)
	}
	if vals := resp.Header.Values("X-User-Id"); len(vals) != 0 {
		t.Errorf("response echoed x-user-id: %v", vals)
	}
	if vals := resp.Header.Values("X-Hindsight-Foo"); len(vals) != 0 {
		t.Errorf("response echoed x-hindsight-foo: %v", vals)
	}
	assertHeaderValues(t, resp.Header, "X-Trace-Id", []string{"trace-me"})
}

// TC-HDR-10: exactly one x-user-id under 100 concurrent mixed-route requests.
func TestTCHdr10ConcurrentSingleUserID(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.bothToken()

	type result struct {
		status int
		err    error
	}
	const n = 100
	results := make(chan result, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			method, path := http.MethodGet, graphPath
			switch i % 4 {
			case 1:
				method, path = http.MethodPost, recallPath
			case 2:
				method, path = http.MethodPost, memoriesPath
			case 3:
				method, path = http.MethodGet, mentalModelsPath
			}
			req, err := http.NewRequestWithContext(t.Context(), method, h.httpSrv.URL+path, nil)
			if err != nil {
				results <- result{err: err}
				return
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			req.Header["x-user-id"] = []string{"a", "b"}
			req.Header["X-USER-ID"] = []string{"c"}
			resp, err := h.client.Do(req)
			if err != nil {
				results <- result{err: err}
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			results <- result{status: resp.StatusCode}
		}(i)
	}
	wg.Wait()
	close(results)
	for res := range results {
		if res.err != nil {
			t.Fatalf("concurrent request error: %v", res.err)
		}
		if res.status != http.StatusOK {
			t.Fatalf("concurrent request status = %d, want 200", res.status)
		}
	}

	recs := h.hindsight.WaitForRequests(n, 5*time.Second)
	if len(recs) != n {
		t.Fatalf("upstream recorded %d requests, want %d", len(recs), n)
	}
	for i, rec := range recs {
		if rec.UserIDCount != 1 || rec.DuplicateUserID {
			t.Fatalf("request %d: x-user-id count=%d duplicate=%v, want 1/false", i, rec.UserIDCount, rec.DuplicateUserID)
		}
		if vals := rec.HeaderValues("X-User-Id"); len(vals) != 1 || vals[0] != defaultSubject {
			t.Fatalf("request %d: x-user-id = %v, want [%s]", i, vals, defaultSubject)
		}
	}
}
