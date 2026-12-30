package server_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rafaelkallis/hindsight-oidc/internal/config"
	"github.com/rafaelkallis/hindsight-oidc/internal/obs"
	"github.com/rafaelkallis/hindsight-oidc/internal/proxy"
	"github.com/rafaelkallis/hindsight-oidc/internal/testutil"
)

var baseURLLineRe = regexp.MustCompile(`(?m)^  base_url: ".*"$`)

func setBaseURL(cfg, baseURL string) string {
	return baseURLLineRe.ReplaceAllString(cfg, fmt.Sprintf("  base_url: %q", baseURL))
}

func replaceLine(cfg, old, new string) string {
	return strings.Replace(cfg, old, new, 1)
}

// TC-ROUTE-01: all allowed methods are forwarded with the same method.
func TestTCRoute01AllowedMethodsForwarded(t *testing.T) {
	h := newReadyHarness(t, withRoutes(appendDefaultRoutes(config.Route{
		Methods: []string{"PUT"},
		Path:    "/v1/default/banks/{bank_id}/mental-models/{mental_model_id}",
		Scope:   "memory:write",
	})...))
	tok := h.bothToken()

	cases := []struct {
		method string
		path   string
		body   []byte
	}{
		{http.MethodGet, graphPath, nil},
		{http.MethodPost, memoriesPath, []byte(`{"content":"hi"}`)},
		{http.MethodPatch, mentalModelsPath + "/mm-1", []byte(`{"name":"x"}`)},
		{http.MethodPut, mentalModelsPath + "/mm-1", []byte(`{"name":"y"}`)},
		{http.MethodDelete, memoriesPath + "/mem-1", nil},
	}
	for i, tc := range cases {
		t.Run(tc.method, func(t *testing.T) {
			resp, body := h.call(t, tc.method, tc.path, tok, tc.body, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d body=%q, want 200", resp.StatusCode, body)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
				t.Errorf("response Content-Type = %q, want application/json", ct)
			}
			if !strings.Contains(body, `"status":"ok"`) {
				t.Errorf("response body = %q, want upstream body passed through", body)
			}
			rec := h.upstreamRecord(t, i+1)
			if rec.Method != tc.method {
				t.Errorf("upstream method = %q, want %q", rec.Method, tc.method)
			}
			if rec.Path != tc.path {
				t.Errorf("upstream path = %q, want %q", rec.Path, tc.path)
			}
		})
	}
}

// TC-ROUTE-02: disallowed methods are rejected before auth with 405 + Allow.
func TestTCRoute02DisallowedMethods(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.readToken()
	initialFetches := h.oidcMock.Requests.Count()

	makeRaw := func(method, target string, withToken bool) string {
		var b strings.Builder
		fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, target)
		b.WriteString("Host: companion\r\n")
		b.WriteString("Connection: close\r\n")
		if withToken {
			b.WriteString("Authorization: Bearer " + tok + "\r\n")
		}
		b.WriteString("Content-Length: 0\r\n\r\n")
		return b.String()
	}

	type methodCase struct {
		name   string
		method string
		target string
	}
	methodCases := []methodCase{
		{"TRACE", "TRACE", graphPath},
		{"CONNECT", "CONNECT", "example.com:443"},
		{"OPTIONS", "OPTIONS", graphPath},
		{"HEAD", "HEAD", graphPath},
		{"arbitrary FOO", "FOO", graphPath},
	}
	for _, mc := range methodCases {
		for _, withToken := range []bool{true, false} {
			name := mc.name + " without auth"
			if withToken {
				name = mc.name + " with auth"
			}
			t.Run(name, func(t *testing.T) {
				raw := h.rawExchange(t, makeRaw(mc.method, mc.target, withToken), 3*time.Second)
				if raw.Status != http.StatusMethodNotAllowed {
					t.Fatalf("status = %d body=%q, want 405", raw.Status, raw.Body)
				}
				assertHeaderValues(t, raw.Header, "Allow", []string{"GET, POST, PUT, PATCH, DELETE"})
				if mc.method != http.MethodHead {
					if raw.Body != `{"error":"method_not_allowed"}` {
						t.Errorf("body = %q, want method_not_allowed", raw.Body)
					}
					if ct := raw.Header.Get("Content-Type"); ct != "application/json" {
						t.Errorf("Content-Type = %q, want application/json", ct)
					}
				}
			})
		}
	}
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times for disallowed methods, want 0", n)
	}
	if got := h.oidcMock.Requests.Count(); got != initialFetches {
		t.Errorf("JWKS fetches changed during method rejects: %d -> %d (method check must precede auth)", initialFetches, got)
	}

	t.Run("configured allowed_methods override reflected in Allow", func(t *testing.T) {
		h2 := newReadyHarness(t, func(cfg string) string {
			return replaceLine(cfg, `allowed_methods: ["GET", "POST", "PUT", "PATCH", "DELETE"]`, `allowed_methods: ["GET", "POST"]`)
		})
		tok2 := h2.readToken()
		rawReq := fmt.Sprintf("DELETE %s HTTP/1.1\r\nHost: companion\r\nConnection: close\r\nAuthorization: Bearer %s\r\n\r\n", graphPath, tok2)
		raw := h2.rawExchange(t, rawReq, 3*time.Second)
		if raw.Status != http.StatusMethodNotAllowed {
			t.Fatalf("DELETE status = %d body=%q, want 405", raw.Status, raw.Body)
		}
		assertHeaderValues(t, raw.Header, "Allow", []string{"GET, POST"})
		if n := h2.hindsight.RecordedCount(); n != 0 {
			t.Fatalf("upstream called %d times, want 0", n)
		}
	})
}

// TC-ROUTE-03: blocked path prefixes are rejected after authentication.
func TestTCRoute03BlockedPaths(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.bothToken()
	blocked := []string{"/mcp", "/mcp/tools", "/ui", "/ui/index.html", "/docs", "/redoc", "/openapi.json"}

	for _, p := range blocked {
		t.Run("authenticated "+p, func(t *testing.T) {
			resp, body := h.call(t, http.MethodGet, p, tok, nil, nil)
			assert403(t, resp, body, obs.ReasonPathBlocked)
		})
	}
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times for blocked paths, want 0", n)
	}
	if got := h.authzFailureCount(t, obs.ReasonPathBlocked); got != float64(len(blocked)) {
		t.Errorf("authz_failures{path_blocked} = %v, want %d", got, len(blocked))
	}

	unauthCount := 0
	for _, p := range blocked {
		t.Run("unauthenticated "+p, func(t *testing.T) {
			resp, body := h.callUnauth(t, http.MethodGet, p)
			assert401(t, resp, body, obs.ReasonMissingToken)
		})
		unauthCount++
	}
	_ = unauthCount
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("unauthenticated blocked request reached upstream")
	}
}

// TC-ROUTE-04: path canonicalization fails closed with 400 invalid_path.
func TestTCRoute04PathCanonicalization(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.bothToken()

	paths := []struct {
		name string
		path string
	}{
		{"encoded slash uppercase", "/v1/default/banks/user:u1%2Fmemories/recall"},
		{"encoded slash lowercase", "/v1/default/banks/user:u1%2fmemories/recall"},
		{"encoded backslash", "/v1/default/banks/user:u1%5Cmemories/recall"},
		{"dot-dot segment", "/v1/default/banks/../memories/recall"},
		{"leading double slash", "//v1/default/banks/user:u1/graph"},
		{"empty middle segment", "/v1/default/banks//user:u1/graph"},
		{"trailing slash", "/v1/default/banks/user:u1/graph/"},
		{"dot segment", "/v1/default/banks/./graph"},
	}
	for _, tc := range paths {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := h.call(t, http.MethodGet, tc.path, tok, nil, nil)
			assertJSONError(t, resp, body, "invalid_path", http.StatusBadRequest)
		})
	}
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times for invalid paths, want 0", n)
	}

	t.Run("invalid path rejected before auth", func(t *testing.T) {
		resp, body := h.callUnauth(t, http.MethodGet, "/v1/default/banks/user:u1/graph/")
		assertJSONError(t, resp, body, "invalid_path", http.StatusBadRequest)
	})
}

// TC-ROUTE-05: path and raw query string are preserved verbatim.
func TestTCRoute05PathAndQueryPreserved(t *testing.T) {
	h := newReadyHarness(t, nil)
	wantPath := "/v1/default/banks/user:abc-123/memories/recall?k=v&x=1%202&empty=&repeat=1&repeat=2"

	resp, body := h.call(t, http.MethodPost, wantPath, h.readToken(), []byte(`{}`), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%q", resp.StatusCode, body)
	}
	rec := h.upstreamRecord(t, 1)
	if rec.Path != wantPath {
		t.Fatalf("upstream path+query = %q, want %q", rec.Path, wantPath)
	}
}

// TC-ROUTE-06: SSE responses stream incrementally and active_streams tracks
// the open stream.
func TestTCRoute06SSEStreaming(t *testing.T) {
	h := newReadyHarness(t, nil)
	h.hindsight.SetResponse(testutil.ResponseBehavior{
		SSE:      []string{"event0", "event1", "event2", "event3", "event4"},
		SSEDelay: 100 * time.Millisecond,
	})

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, h.httpSrv.URL+recallPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+h.readToken())
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatalf("stream request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}

	br := bufio.NewReader(resp.Body)
	firstLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read first SSE line: %v", err)
	}
	firstAt := time.Now()
	if !strings.Contains(firstLine, "data: event0") {
		t.Fatalf("first SSE line = %q, want event0", firstLine)
	}

	fams := h.scrapeMetrics(t)
	if v := metricValue(fams, obs.MetricActiveStreams, nil); v != 1 {
		t.Errorf("active_streams during stream = %v, want 1", v)
	}

	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read rest of stream: %v", err)
	}
	lastAt := time.Now()
	whole := firstLine + string(rest)
	for i := 0; i < 5; i++ {
		if !strings.Contains(whole, fmt.Sprintf("data: event%d", i)) {
			t.Errorf("stream missing event%d: %q", i, whole)
		}
	}
	if !strings.Contains(whole, "data: [DONE]") {
		t.Errorf("stream missing [DONE]: %q", whole)
	}
	if frames := strings.Count(whole, "data: "); frames != 6 {
		t.Errorf("frame count = %d, want 6 (5 events + DONE)", frames)
	}
	if elapsed := lastAt.Sub(firstAt); elapsed < 250*time.Millisecond {
		t.Errorf("stream drained in %v; events were buffered instead of streamed incrementally", elapsed)
	}

	waitUntil(t, 3*time.Second, func() bool {
		return metricValue(h.scrapeMetrics(t), obs.MetricActiveStreams, nil) == 0
	}, "active_streams to return to 0 after stream completion")
}

// TC-ROUTE-07: chunked responses stream incrementally with valid framing.
func TestTCRoute07ChunkedStreaming(t *testing.T) {
	h := newReadyHarness(t, nil)
	h.hindsight.SetResponse(testutil.ResponseBehavior{
		Chunked:    []string{"chunk-a", "chunk-b", "chunk-c"},
		ChunkDelay: 100 * time.Millisecond,
	})

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, h.httpSrv.URL+recallPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+h.readToken())
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	sawChunked := false
	for _, te := range resp.TransferEncoding {
		if te == "chunked" {
			sawChunked = true
		}
	}
	if !sawChunked {
		t.Errorf("TransferEncoding = %v, want chunked", resp.TransferEncoding)
	}

	br := bufio.NewReader(resp.Body)
	first := make([]byte, len("chunk-a"))
	if _, err := io.ReadFull(br, first); err != nil {
		t.Fatalf("read first chunk: %v", err)
	}
	if string(first) != "chunk-a" {
		t.Fatalf("first chunk = %q", first)
	}
	firstAt := time.Now()
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read rest: %v", err)
	}
	if string(rest) != "chunk-bchunk-c" {
		t.Fatalf("rest = %q, want chunk-bchunk-c", rest)
	}
	if elapsed := time.Since(firstAt); elapsed < 150*time.Millisecond {
		t.Errorf("remaining chunks arrived in %v; response appears buffered rather than streamed", elapsed)
	}
}

// TC-ROUTE-08: health and metrics endpoints bypass auth; non-exact paths fall
// through the pipeline.
func TestTCRoute08HealthAndMetrics(t *testing.T) {
	h := newReadyHarness(t, nil)
	fetches := h.oidcMock.Requests.Count()

	resp, body := h.callUnauth(t, http.MethodGet, "/healthz")
	if resp.StatusCode != http.StatusOK || body != `{"status":"ok"}` {
		t.Errorf("/healthz = %d %q, want 200 {\"status\":\"ok\"}", resp.StatusCode, body)
	}
	resp, body = h.callUnauth(t, http.MethodGet, "/readyz")
	if resp.StatusCode != http.StatusOK || body != `{"status":"ready"}` {
		t.Errorf("/readyz = %d %q, want 200 {\"status\":\"ready\"}", resp.StatusCode, body)
	}
	resp, body = h.callUnauth(t, http.MethodGet, "/metrics")
	if resp.StatusCode != http.StatusOK {
		t.Errorf("/metrics = %d", resp.StatusCode)
	}
	if !strings.Contains(body, obs.MetricRequestsTotal) {
		t.Errorf("/metrics body missing %s", obs.MetricRequestsTotal)
	}

	resp, body = h.callUnauth(t, http.MethodPost, "/healthz")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /healthz = %d %q, want 405", resp.StatusCode, body)
	}
	assertHeaderValues(t, resp.Header, "Allow", []string{"GET"})

	resp, body = h.callUnauth(t, http.MethodPost, "/metrics")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /metrics = %d %q, want 405", resp.StatusCode, body)
	}

	resp, body = h.callUnauth(t, http.MethodGet, "/healthz/")
	assertJSONError(t, resp, body, "invalid_path", http.StatusBadRequest)
	resp, body = h.callUnauth(t, http.MethodGet, "/metrics/")
	assertJSONError(t, resp, body, "invalid_path", http.StatusBadRequest)

	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times by observability endpoints, want 0", n)
	}
	if got := h.oidcMock.Requests.Count(); got != fetches {
		t.Errorf("JWKS fetches changed during observability requests: %d -> %d", fetches, got)
	}
}

// TC-ROUTE-09: request bodies stream through byte-identically for JSON and
// non-JSON content types.
func TestTCRoute09BodyUnmodified(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.writeToken()

	type bodyCase struct {
		name        string
		contentType string
		body        []byte
	}
	multipart := []byte("------testboundary\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nvalue\r\n------testboundary--\r\n")
	binary := []byte{0x00, 0x01, 0xff, 0xfe, 'a', 'b', '\r', '\n', 0x7f}
	jsonBody := []byte("{ \"z\" : 1,\n  \"a\": [2, 3] }")
	cases := []bodyCase{
		{"json", "application/json", jsonBody},
		{"multipart", "multipart/form-data; boundary=----testboundary", multipart},
		{"octet-stream", "application/octet-stream", binary},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headers := headerMap("Content-Type", tc.contentType)
			resp, body := h.call(t, http.MethodPost, memoriesPath, tok, tc.body, headers)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d body=%q", resp.StatusCode, body)
			}
			rec := h.upstreamRecord(t, i+1)
			if string(rec.Body) != string(tc.body) {
				t.Errorf("upstream body = %q, want byte-identical %q", rec.Body, tc.body)
			}
			if rec.ContentLength != int64(len(tc.body)) {
				t.Errorf("upstream Content-Length = %d, want %d", rec.ContentLength, len(tc.body))
			}
			if got := rec.Header.Get("Content-Type"); got != tc.contentType {
				t.Errorf("upstream Content-Type = %q, want %q", got, tc.contentType)
			}
			if rec.ReadError != "" {
				t.Errorf("upstream read error: %s", rec.ReadError)
			}
		})
	}
}

// TC-ROUTE-10: request body size cap behavior for known-length, chunked, and
// unlimited configurations.
func TestTCRoute10RequestBodyCap(t *testing.T) {
	t.Run("known Content-Length over cap rejected before upstream", func(t *testing.T) {
		h := newReadyHarness(t, func(cfg string) string {
			return replaceLine(cfg, "max_request_body_bytes: 10485760", "max_request_body_bytes: 1024")
		})
		body := []byte(strings.Repeat("x", 2048))
		resp, respBody := h.call(t, http.MethodPost, recallPath, h.readToken(), body, nil)
		assertJSONError(t, resp, respBody, proxy.ReasonRequestBodyTooLarge, http.StatusRequestEntityTooLarge)
		if n := h.hindsight.RecordedCount(); n != 0 {
			t.Fatalf("upstream called %d times for oversized known-length body, want 0", n)
		}
	})

	t.Run("chunked unknown-length over cap aborted with 413", func(t *testing.T) {
		h := newReadyHarness(t, func(cfg string) string {
			return replaceLine(cfg, "max_request_body_bytes: 10485760", "max_request_body_bytes: 1024")
		})
		body := io.NopCloser(strings.NewReader(strings.Repeat("y", 2048)))
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, h.httpSrv.URL+recallPath, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+h.readToken())
		resp, err := h.client.Do(req)
		if err != nil {
			t.Fatalf("client request failed: %v", err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d body=%q, want 413", resp.StatusCode, raw)
		}
		if string(raw) != `{"error":"request_body_too_large"}` {
			t.Errorf("body = %q", raw)
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			recs := h.hindsight.Recorded()
			if len(recs) > 0 {
				rec := recs[0]
				if rec.ReadError == "" && len(rec.Body) >= 2048 {
					t.Fatalf("upstream received full oversized body; request was not aborted")
				}
				break
			}
			if time.Now().After(deadline) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	})

	t.Run("caps disabled with zero forwards 1 MiB", func(t *testing.T) {
		h := newReadyHarness(t, func(cfg string) string {
			return replaceLine(cfg, "max_request_body_bytes: 10485760", "max_request_body_bytes: 0")
		})
		body := []byte(strings.Repeat("z", 1<<20))
		resp, respBody := h.call(t, http.MethodPost, memoriesPath, h.writeToken(), body, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d body=%q, want 200", resp.StatusCode, respBody)
		}
		rec := h.upstreamRecord(t, 1)
		if len(rec.Body) != 1<<20 {
			t.Fatalf("upstream body len = %d, want %d", len(rec.Body), 1<<20)
		}
	})
}

// TC-ROUTE-11: client disconnect mid-stream cancels the upstream request.
func TestTCRoute11ClientDisconnectCancelsUpstream(t *testing.T) {
	h := newReadyHarness(t, nil)
	h.hindsight.SetResponse(testutil.ResponseBehavior{
		SSE:      []string{"c0", "c1", "c2", "c3", "c4"},
		SSEDelay: 200 * time.Millisecond,
	})
	baseline := len(h.accessEntries())

	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.httpSrv.URL+recallPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+h.readToken())
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatalf("stream request failed: %v", err)
	}
	br := bufio.NewReader(resp.Body)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "data:") {
		t.Fatalf("first SSE line = %q err=%v", line, err)
	}
	cancel()
	_ = resp.Body.Close()

	waitUntil(t, 3*time.Second, func() bool {
		return h.hindsight.DisconnectedCount() >= 1
	}, "upstream to observe client disconnect")

	entry := h.waitOneAccess(t, baseline)
	if reason := entry["reason"]; reason != proxy.ReasonClientCanceled {
		t.Errorf("access reason = %v, want %q", reason, proxy.ReasonClientCanceled)
	}
	if status := entry["status"]; status != float64(http.StatusOK) && status != float64(proxy.StatusClientClosedRequest) {
		t.Errorf("access status = %v, want 200 or 499", status)
	}

	waitUntil(t, 3*time.Second, func() bool {
		return metricValue(h.scrapeMetrics(t), obs.MetricActiveStreams, nil) == 0
	}, "active_streams gauge to return to 0 after disconnect")
}

// TC-ROUTE-12: upstream unreachable (502), header timeout (504), and upstream
// status pass-through with access-log reporting.
func TestTCRoute12UpstreamErrors(t *testing.T) {
	t.Run("unreachable upstream maps to 502 without leaking secrets", func(t *testing.T) {
		port := testutil.MustFreePort()
		h := newReadyHarness(t, func(cfg string) string {
			return setBaseURL(cfg, fmt.Sprintf("http://127.0.0.1:%d", port))
		})
		tok := h.readToken()
		resp, body := h.call(t, http.MethodGet, graphPath+"?secretquery=leakme", tok, nil, nil)
		assertJSONError(t, resp, body, proxy.ReasonUpstreamError, http.StatusBadGateway)
		if n := h.hindsight.RecordedCount(); n != 0 {
			t.Fatalf("mock upstream unexpectedly called")
		}
		logs := h.logs.String()
		for _, secret := range []string{tok, testServiceKey, "secretquery=leakme", "Bearer"} {
			if strings.Contains(logs, secret) {
				t.Errorf("logs leaked %q", secret)
			}
		}
	})

	t.Run("stalled upstream headers map to 504 and cancel upstream", func(t *testing.T) {
		h := newReadyHarness(t, func(cfg string) string {
			return replaceLine(cfg, `stream_response_timeout: "300s"`, `stream_response_timeout: "100ms"`)
		})
		h.hindsight.SetResponse(testutil.ResponseBehavior{Stall: 500 * time.Millisecond})
		baseline := len(h.accessEntries())

		resp, body := h.call(t, http.MethodGet, graphPath, h.readToken(), nil, nil)
		assertJSONError(t, resp, body, proxy.ReasonUpstreamTimeout, http.StatusGatewayTimeout)
		waitUntil(t, 2*time.Second, func() bool {
			return h.hindsight.DisconnectedCount() >= 1
		}, "upstream cancellation after 504")
		entry := h.waitOneAccess(t, baseline)
		if entry["reason"] != proxy.ReasonUpstreamTimeout {
			t.Errorf("access reason = %v, want upstream_timeout", entry["reason"])
		}
		if entry["status"] != float64(http.StatusGatewayTimeout) {
			t.Errorf("access status = %v, want 504", entry["status"])
		}
	})

	t.Run("upstream status/headers/body passed through unchanged", func(t *testing.T) {
		h := newReadyHarness(t, nil)
		tok := h.readToken()
		for _, status := range []int{http.StatusBadRequest, http.StatusNotFound, http.StatusInternalServerError} {
			h.hindsight.SetResponse(testutil.ResponseBehavior{
				Status:  status,
				Headers: map[string]string{"X-Upstream": "yes", "Content-Type": "application/json"},
				Raw:     []byte(`{"upstream":"error-body"}`),
			})
			baseline := len(h.accessEntries())
			resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
			if resp.StatusCode != status {
				t.Errorf("status = %d, want %d", resp.StatusCode, status)
			}
			if body != `{"upstream":"error-body"}` {
				t.Errorf("body = %q, want upstream body unchanged", body)
			}
			if got := resp.Header.Get("X-Upstream"); got != "yes" {
				t.Errorf("X-Upstream = %q, want yes", got)
			}
			entry := h.waitOneAccess(t, baseline)
			if entry["status"] != float64(status) {
				t.Errorf("access status = %v, want %d", entry["status"], status)
			}
			if entry["upstream_status"] != float64(status) {
				t.Errorf("access upstream_status = %v, want %d", entry["upstream_status"], status)
			}
			if _, hasReason := entry["reason"]; hasReason {
				t.Errorf("upstream %d pass-through must not carry a proxy rejection reason, got %v", status, entry["reason"])
			}
		}

		// Still healthy after errors.
		h.hindsight.SetResponse(testutil.ResponseBehavior{JSON: map[string]any{"status": "ok"}})
		resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("post-error request status = %d body=%q", resp.StatusCode, body)
		}
	})
}

// TC-ROUTE-13: hop-by-hop headers stripped in both directions, including
// Connection-named headers; streaming survives longer than read_header_timeout.
func TestTCRoute13HopByHopAndFraming(t *testing.T) {
	t.Run("hop-by-hop headers stripped both ways", func(t *testing.T) {
		h := newReadyHarness(t, nil)
		h.hindsight.SetResponse(testutil.ResponseBehavior{
			Status: http.StatusOK,
			JSON:   map[string]any{"ok": true},
			Headers: map[string]string{
				"Connection":   "x-remove-me",
				"X-Remove-Me":  "secret-hop",
				"Keep-Alive":   "timeout=5",
				"X-Normal":     "keep",
				"Content-Type": "application/json",
			},
		})
		tok := h.readToken()
		rawReq := "POST " + recallPath + " HTTP/1.1\r\n" +
			"Host: companion\r\n" +
			"Authorization: Bearer " + tok + "\r\n" +
			"Content-Type: application/json\r\n" +
			"Content-Length: 2\r\n" +
			"Connection: x-hop\r\n" +
			"X-Hop: secret-hop-request\r\n" +
			"Keep-Alive: timeout=5\r\n" +
			"TE: trailers\r\n" +
			"Proxy-Connection: close\r\n" +
			"Proxy-Authorization: Basic abc\r\n" +
			"Trailer: X-Foo\r\n" +
			"\r\n{}"

		raw := h.rawExchange(t, rawReq, 3*time.Second)
		if raw.Status != http.StatusOK {
			t.Fatalf("status = %d body=%q, want 200", raw.Status, raw.Body)
		}
		if !strings.Contains(raw.Body, `"ok":true`) {
			t.Errorf("response body = %q", raw.Body)
		}
		assertHeaderValues(t, raw.Header, "X-Normal", []string{"keep"})
		assertHeaderValues(t, raw.Header, "Content-Type", []string{"application/json"})
		for _, forbidden := range []string{"X-Remove-Me", "Keep-Alive", "Connection", "Proxy-Connection"} {
			if vals := raw.Header.Values(forbidden); len(vals) != 0 {
				t.Errorf("response leaked hop-by-hop header %s=%v", forbidden, vals)
			}
		}

		rec := h.upstreamRecord(t, 1)
		if string(rec.Body) != "{}" {
			t.Errorf("upstream body = %q, want {}", rec.Body)
		}
		if got := rec.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("upstream Content-Type = %q", got)
		}
		for _, forbidden := range []string{"X-Hop", "Te", "Keep-Alive", "Proxy-Connection", "Proxy-Authorization", "Trailer"} {
			if vals := rec.Header.Values(forbidden); len(vals) != 0 {
				t.Errorf("upstream received hop-by-hop header %s=%v", forbidden, vals)
			}
		}
		for _, conn := range rec.Header.Values("Connection") {
			if strings.Contains(strings.ToLower(conn), "x-hop") {
				t.Errorf("upstream received Connection-named header token: %q", conn)
			}
		}
	})

	t.Run("stream longer than read_header_timeout completes", func(t *testing.T) {
		h := newReadyHarness(t, func(cfg string) string {
			return replaceLine(cfg, `read_header_timeout: "5s"`, `read_header_timeout: "100ms"`)
		})
		h.hindsight.SetResponse(testutil.ResponseBehavior{
			SSE:      []string{"a", "b", "c"},
			SSEDelay: 150 * time.Millisecond,
		})
		start := time.Now()
		resp, body := h.call(t, http.MethodPost, recallPath, h.readToken(), nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d body=%q, want 200", resp.StatusCode, body)
		}
		for _, want := range []string{"data: a", "data: b", "data: c", "data: [DONE]"} {
			if !strings.Contains(body, want) {
				t.Errorf("stream body missing %q: %q", want, body)
			}
		}
		if elapsed := time.Since(start); elapsed < 300*time.Millisecond {
			t.Errorf("stream completed too quickly (%v); expected > read_header_timeout", elapsed)
		}
	})
}
