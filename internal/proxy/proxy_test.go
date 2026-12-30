package proxy_test

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rafaelkallis/hindsight-oidc/internal/proxy"
	"github.com/rafaelkallis/hindsight-oidc/internal/testutil"
)

func newCaptureLogger(c *testutil.LogCapture) *slog.Logger {
	return slog.New(c.NewJSONHandler(slog.LevelDebug))
}

func mustProxy(t *testing.T, opts proxy.Options) *proxy.Proxy {
	t.Helper()
	p, err := proxy.New(opts)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	return p
}

func newRequest(t *testing.T, method, url string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, url, body)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	return req
}

// TestTransportTuning covers TC-NFR-04: transport settings are pinned and
// sequential requests reuse a single upstream connection.
func TestTransportTuning(t *testing.T) {
	p := mustProxy(t, proxy.Options{
		BaseURL:               "http://127.0.0.1:1",
		StreamResponseTimeout: 42 * time.Second,
	})
	tr := p.Transport()
	if tr.MaxIdleConnsPerHost < 100 {
		t.Errorf("MaxIdleConnsPerHost = %d, want >= 100", tr.MaxIdleConnsPerHost)
	}
	if tr.MaxIdleConns < tr.MaxIdleConnsPerHost {
		t.Errorf("MaxIdleConns = %d, want >= MaxIdleConnsPerHost (%d)", tr.MaxIdleConns, tr.MaxIdleConnsPerHost)
	}
	if tr.IdleConnTimeout <= 0 {
		t.Errorf("IdleConnTimeout = %v, want > 0", tr.IdleConnTimeout)
	}
	if tr.ResponseHeaderTimeout != 42*time.Second {
		t.Errorf("ResponseHeaderTimeout = %v, want 42s", tr.ResponseHeaderTimeout)
	}
	if !tr.DisableCompression {
		t.Error("DisableCompression must be true for a byte-transparent proxy")
	}

	// Default timeout used when zero.
	pDefault := mustProxy(t, proxy.Options{BaseURL: "http://127.0.0.1:1"})
	if got := pDefault.Transport().ResponseHeaderTimeout; got != proxy.DefaultStreamResponseTimeout {
		t.Errorf("default ResponseHeaderTimeout = %v, want %v", got, proxy.DefaultStreamResponseTimeout)
	}

	// Invalid base URLs are rejected.
	for _, bad := range []string{"", "ftp://x", "://bad", "http://"} {
		if _, err := proxy.New(proxy.Options{BaseURL: bad}); err == nil {
			t.Errorf("proxy.New(%q) = nil error, want error", bad)
		}
	}
}

func TestTransportReusesConnections(t *testing.T) {
	var newConns atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	}))
	upstream.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			newConns.Add(1)
		}
	}
	upstream.Start()
	defer upstream.Close()

	p := mustProxy(t, proxy.Options{BaseURL: upstream.URL})
	for i := 0; i < 20; i++ {
		rec := httptest.NewRecorder()
		req := newRequest(t, http.MethodGet, "http://companion.local/v1/ping", nil)
		res := p.Forward(rec, req, 0)
		if res.Status != http.StatusOK {
			t.Fatalf("request %d status = %d, want 200", i, res.Status)
		}
		if rec.Body.String() != "ok" {
			t.Fatalf("request %d body = %q", i, rec.Body.String())
		}
	}
	if n := newConns.Load(); n > 2 {
		t.Fatalf("20 sequential requests opened %d upstream connections; connection reuse is broken", n)
	}
}

// TestForwardPreservesRequestAndResponse covers TC-ROUTE-05, TC-ROUTE-09 and
// basic pass-through behavior.
func TestForwardPreservesRequestAndResponse(t *testing.T) {
	mock := testutil.NewMockHindsight()
	defer mock.Close()
	p := mustProxy(t, proxy.Options{BaseURL: mock.URL()})

	const rawQuery = "k=v&x=1%202&empty=&repeat=1&repeat=2"
	const path = "/v1/default/banks/user:abc-123/memories/recall?" + rawQuery
	body := `{"b":1,"a":2}`

	req := newRequest(t, http.MethodPost, "http://companion.local"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Client-Version", "2")
	req.Header.Set("Authorization", "Bearer upstream-key")
	req.Header.Set("X-User-Id", "user-1")

	rec := httptest.NewRecorder()
	res := p.Forward(rec, req, 0)
	if res.Status != http.StatusOK || res.UpstreamStatus != http.StatusOK {
		t.Fatalf("status = %d upstream = %d, want 200/200", res.Status, res.UpstreamStatus)
	}
	if res.Reason != proxy.ReasonNone {
		t.Errorf("reason = %q, want empty", res.Reason)
	}
	if res.BytesIn != int64(len(body)) {
		t.Errorf("BytesIn = %d, want %d", res.BytesIn, len(body))
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("response Content-Type = %q", ct)
	}
	if !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Errorf("response body = %q, want upstream JSON", rec.Body.String())
	}

	recs := mock.Recorded()
	if len(recs) != 1 {
		t.Fatalf("upstream recorded %d requests, want 1", len(recs))
	}
	got := recs[0]
	if got.Method != http.MethodPost {
		t.Errorf("upstream method = %q", got.Method)
	}
	if got.Path != path {
		t.Errorf("upstream path = %q, want %q", got.Path, path)
	}
	if string(got.Body) != body {
		t.Errorf("upstream body = %q, want byte-identical %q", got.Body, body)
	}
	if got.ContentLength != int64(len(body)) {
		t.Errorf("upstream Content-Length = %d, want %d", got.ContentLength, len(body))
	}
	if got.Header.Get("Content-Type") != "application/json" ||
		got.Header.Get("Accept") != "application/json" ||
		got.Header.Get("X-Client-Version") != "2" {
		t.Errorf("upstream headers not preserved: %v", got.Header)
	}
	if vals := got.HeaderValues("X-User-Id"); len(vals) != 1 || vals[0] != "user-1" {
		t.Errorf("upstream x-user-id = %v", vals)
	}
}

func TestBaseURLPathPrefixJoined(t *testing.T) {
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RequestURI()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	p := mustProxy(t, proxy.Options{BaseURL: upstream.URL + "/prefix"})
	rec := httptest.NewRecorder()
	req := newRequest(t, http.MethodGet, "http://companion.local/v1/x?q=1", nil)
	if res := p.Forward(rec, req, 0); res.Status != http.StatusOK {
		t.Fatalf("status = %d", res.Status)
	}
	if gotPath != "/prefix/v1/x?q=1" {
		t.Fatalf("upstream request URI = %q, want /prefix/v1/x?q=1", gotPath)
	}
}

// TestRequestBodyCapKnownLength covers TC-ROUTE-10(a): a known Content-Length
// above the cap is rejected before contacting the upstream.
func TestRequestBodyCapKnownLength(t *testing.T) {
	mock := testutil.NewMockHindsight()
	defer mock.Close()
	p := mustProxy(t, proxy.Options{BaseURL: mock.URL()})

	body := strings.Repeat("x", 2048)
	req := newRequest(t, http.MethodPost, "http://companion.local/v1/default/banks/b/memories/recall", strings.NewReader(body))
	rec := httptest.NewRecorder()
	res := p.Forward(rec, req, 1024)

	if res.Status != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", res.Status)
	}
	if res.Reason != proxy.ReasonRequestBodyTooLarge {
		t.Errorf("reason = %q, want %q", res.Reason, proxy.ReasonRequestBodyTooLarge)
	}
	if got := rec.Body.String(); got != `{"error":"request_body_too_large"}` {
		t.Errorf("body = %q", got)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	if n := mock.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times for oversized known-length request, want 0", n)
	}
}

// TestRequestBodyCapKnownLengthUnderCap passes byte-identical bodies through.
func TestRequestBodyCapKnownLengthUnderCap(t *testing.T) {
	mock := testutil.NewMockHindsight()
	defer mock.Close()
	p := mustProxy(t, proxy.Options{BaseURL: mock.URL()})

	body := strings.Repeat("x", 1024)
	req := newRequest(t, http.MethodPost, "http://companion.local/v1/default/banks/b/memories", strings.NewReader(body))
	rec := httptest.NewRecorder()
	if res := p.Forward(rec, req, 1024); res.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200 for body exactly at cap", res.Status)
	}
	recs := mock.WaitForRequests(1, time.Second)
	if len(recs) != 1 || len(recs[0].Body) != 1024 {
		t.Fatalf("upstream body len = %d, want 1024", len(recs[0].Body))
	}
}

// TestRequestBodyCapChunked covers TC-ROUTE-10(b): an unknown-length (chunked)
// body that exceeds the cap is aborted and the client gets 413.
func TestRequestBodyCapChunked(t *testing.T) {
	mock := testutil.NewMockHindsight()
	defer mock.Close()
	p := mustProxy(t, proxy.Options{BaseURL: mock.URL()})

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.Forward(w, r, 1024)
	}))
	defer proxySrv.Close()

	// io.NopCloser reader is not recognized by http.NewRequest, so the client
	// sends Transfer-Encoding: chunked with unknown length.
	body := io.NopCloser(strings.NewReader(strings.Repeat("y", 2048)))
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, proxySrv.URL+"/v1/default/banks/b/memories", body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("client request failed: %v", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d body=%q, want 413", resp.StatusCode, respBody)
	}
	if string(respBody) != `{"error":"request_body_too_large"}` {
		t.Errorf("body = %q", respBody)
	}

	// The upstream request must have been aborted (not delivered as a valid
	// complete body). Wait briefly for the upstream handler to observe it.
	deadline := time.Now().Add(2 * time.Second)
	for {
		recs := mock.Recorded()
		if len(recs) > 0 {
			rec := recs[0]
			if rec.ReadError == "" && len(rec.Body) >= 2048 {
				t.Fatalf("upstream received the full oversized body (len=%d); request was not aborted", len(rec.Body))
			}
			break
		}
		if time.Now().After(deadline) {
			break // upstream may never have seen the request at all
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRequestBodyCapUnlimited covers TC-ROUTE-10(c): max 0 disables the cap.
func TestRequestBodyCapUnlimited(t *testing.T) {
	mock := testutil.NewMockHindsight()
	defer mock.Close()
	p := mustProxy(t, proxy.Options{BaseURL: mock.URL()})

	body := strings.Repeat("z", 1<<20)
	req := newRequest(t, http.MethodPost, "http://companion.local/v1/default/banks/b/memories", strings.NewReader(body))
	rec := httptest.NewRecorder()
	res := p.Forward(rec, req, 0)
	if res.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.Status)
	}
	recs := mock.WaitForRequests(1, 2*time.Second)
	if len(recs) != 1 || len(recs[0].Body) != 1<<20 {
		t.Fatalf("upstream body len = %d, want %d", len(recs[0].Body), 1<<20)
	}
}

// TestRequestBodyCapChunkedBoundary verifies an exactly-at-cap unknown-length
// body passes through.
func TestRequestBodyCapChunkedBoundary(t *testing.T) {
	mock := testutil.NewMockHindsight()
	defer mock.Close()
	p := mustProxy(t, proxy.Options{BaseURL: mock.URL()})
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.Forward(w, r, 1024)
	}))
	defer proxySrv.Close()

	body := io.NopCloser(strings.NewReader(strings.Repeat("q", 1024)))
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, proxySrv.URL+"/v1/default/banks/b/memories", body)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 for body exactly at cap", resp.StatusCode)
	}
}

// TestSSEStreamingIncremental covers TC-ROUTE-06: the first SSE event reaches
// the client while the upstream is still blocked, proving no buffering.
func TestSSEStreamingIncremental(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		fl := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: one\n\n")
		fl.Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "data: two\n\n")
		fl.Flush()
	}))
	defer upstream.Close()

	p := mustProxy(t, proxy.Options{BaseURL: upstream.URL})
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.Forward(w, r, 0)
	}))
	defer proxySrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, proxySrv.URL+"/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type = %q, want text/event-stream", ct)
	}

	br := bufio.NewReader(resp.Body)
	type firstEvent struct {
		line string
		err  error
	}
	ch := make(chan firstEvent, 1)
	go func() {
		line, err := br.ReadString('\n')
		ch <- firstEvent{line, err}
	}()

	select {
	case ev := <-ch:
		if ev.err != nil {
			t.Fatalf("reading first event: %v", ev.err)
		}
		if !strings.Contains(ev.line, "data: one") {
			t.Fatalf("first event = %q, want data: one", ev.line)
		}
	case <-time.After(1000 * time.Millisecond):
		t.Fatal("first SSE event was not delivered while upstream was still streaming (buffered)")
	}

	unblock()
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read rest: %v", err)
	}
	if !strings.Contains(string(rest), "data: two") {
		t.Fatalf("remaining stream = %q, want data: two", rest)
	}
}

// TestChunkedStreamingIncremental covers TC-ROUTE-07.
func TestChunkedStreamingIncremental(t *testing.T) {
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		fl := w.(http.Flusher)
		_, _ = io.WriteString(w, "first-chunk")
		fl.Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "second-chunk")
		fl.Flush()
	}))
	defer upstream.Close()

	p := mustProxy(t, proxy.Options{BaseURL: upstream.URL})
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.Forward(w, r, 0)
	}))
	defer proxySrv.Close()

	resp, err := http.Get(proxySrv.URL + "/chunked")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	br := bufio.NewReader(resp.Body)
	first := make(chan string, 1)
	go func() {
		buf := make([]byte, len("first-chunk"))
		_, _ = io.ReadFull(br, buf)
		first <- string(buf)
	}()
	select {
	case got := <-first:
		if got != "first-chunk" {
			t.Fatalf("first chunk = %q", got)
		}
	case <-time.After(1000 * time.Millisecond):
		close(release)
		t.Fatal("first chunk not delivered before upstream completed (buffered)")
	}
	close(release)
	rest, _ := io.ReadAll(br)
	if string(rest) != "second-chunk" {
		t.Fatalf("rest = %q, want second-chunk", rest)
	}
	// The proxy flushes per read and never sets Content-Length, so the client
	// observes chunked framing.
	sawChunked := false
	for _, te := range resp.TransferEncoding {
		if te == "chunked" {
			sawChunked = true
		}
	}
	if !sawChunked {
		t.Errorf("TransferEncoding = %v, want chunked", resp.TransferEncoding)
	}
}

// TestHopHeadersStripped covers TC-ROUTE-13 at the proxy layer.
func TestHopHeadersStripped(t *testing.T) {
	var mu sync.Mutex
	var gotHeader http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotHeader = r.Header.Clone()
		mu.Unlock()
		w.Header().Set("Connection", "x-remove-me")
		w.Header().Set("X-Remove-Me", "secret-hop")
		w.Header().Set("Keep-Alive", "timeout=5")
		w.Header().Set("X-Normal", "keep")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	p := mustProxy(t, proxy.Options{BaseURL: upstream.URL})
	req := newRequest(t, http.MethodGet, "http://companion.local/v1/default/banks/b/graph", nil)
	req.Header.Set("Connection", "x-hop")
	req.Header.Set("X-Hop", "secret-hop-request")
	req.Header.Set("Keep-Alive", "timeout=5")
	req.Header.Set("Te", "trailers")
	req.Header.Set("Proxy-Connection", "close")
	req.Header.Set("Proxy-Authorization", "Basic abc")
	req.Header.Set("Trailer", "X-Foo")
	req.Header.Set("Content-Type", "application/json")

	rec := httptest.NewRecorder()
	res := p.Forward(rec, req, 0)
	if res.Status != http.StatusOK {
		t.Fatalf("status = %d", res.Status)
	}
	if got := rec.Header().Get("X-Normal"); got != "keep" {
		t.Errorf("X-Normal = %q, want keep", got)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	for _, forbidden := range []string{"Connection", "X-Remove-Me", "Keep-Alive", "Transfer-Encoding"} {
		if vals, ok := rec.Header()[forbidden]; ok {
			t.Errorf("response still contains hop-by-hop header %s=%v", forbidden, vals)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if gotHeader == nil {
		t.Fatal("upstream did not observe request")
	}
	for _, forbidden := range []string{
		"X-Hop", "Connection", "Keep-Alive", "Te", "Proxy-Connection",
		"Proxy-Authorization", "Trailer",
	} {
		if vals := gotHeader.Values(forbidden); len(vals) > 0 {
			t.Errorf("upstream received hop-by-hop request header %s=%v", forbidden, vals)
		}
	}
	if gotHeader.Get("Content-Type") != "application/json" {
		t.Errorf("upstream Content-Type = %q", gotHeader.Get("Content-Type"))
	}
}

// TestUpstreamUnreachable covers TC-ROUTE-12(a): connection refused -> 502,
// logged without secrets.
func TestUpstreamUnreachable(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()

	capture := testutil.NewLogCapture()
	logger := newCaptureLogger(capture)
	p := mustProxy(t, proxy.Options{BaseURL: "http://" + addr, Logger: logger})

	req := newRequest(t, http.MethodPost, "http://companion.local/v1/default/banks/b/memories/recall?secretquery=leakme", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer client-jwt-secret-token")
	req.Header.Set("Content-Type", "application/json")

	rec := httptest.NewRecorder()
	res := p.Forward(rec, req, 0)
	if res.Status != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", res.Status)
	}
	if res.Reason != proxy.ReasonUpstreamError {
		t.Errorf("reason = %q, want %q", res.Reason, proxy.ReasonUpstreamError)
	}
	if res.UpstreamStatus != 0 {
		t.Errorf("UpstreamStatus = %d, want 0", res.UpstreamStatus)
	}
	if got := rec.Body.String(); got != `{"error":"upstream_error"}` {
		t.Errorf("body = %q", got)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	logs := capture.String()
	for _, secret := range []string{"secretquery=leakme", "client-jwt-secret-token", "Bearer"} {
		if strings.Contains(logs, secret) {
			t.Errorf("upstream error log leaked %q: %s", secret, logs)
		}
	}
	if !strings.Contains(logs, "upstream request failed") {
		t.Errorf("expected generic upstream failure log, got: %s", logs)
	}
}

// TestUpstreamHeaderTimeout covers TC-ROUTE-12(b): a stalled upstream header
// wait maps to 504 and cancels the upstream request.
func TestUpstreamHeaderTimeout(t *testing.T) {
	mock := testutil.NewMockHindsight()
	defer mock.Close()
	mock.SetResponse(testutil.ResponseBehavior{Stall: 500 * time.Millisecond})

	p := mustProxy(t, proxy.Options{BaseURL: mock.URL(), StreamResponseTimeout: 60 * time.Millisecond})
	req := newRequest(t, http.MethodGet, "http://companion.local/v1/default/banks/b/graph", nil)
	rec := httptest.NewRecorder()
	res := p.Forward(rec, req, 0)

	if res.Status != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want 504", res.Status)
	}
	if res.Reason != proxy.ReasonUpstreamTimeout {
		t.Errorf("reason = %q, want %q", res.Reason, proxy.ReasonUpstreamTimeout)
	}
	if got := rec.Body.String(); got != `{"error":"upstream_timeout"}` {
		t.Errorf("body = %q", got)
	}
	deadline := time.Now().Add(2 * time.Second)
	for mock.DisconnectedCount() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("upstream request was not cancelled after 504")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestResponseTimeoutDoesNotBoundBody ensures stream_response_timeout only
// covers response headers; a longer streaming body still completes.
func TestResponseTimeoutDoesNotBoundBody(t *testing.T) {
	mock := testutil.NewMockHindsight()
	defer mock.Close()
	mock.SetResponse(testutil.ResponseBehavior{
		SSE:      []string{"a", "b", "c"},
		SSEDelay: 80 * time.Millisecond, // 3 frames + gaps > 240ms > timeout
	})
	p := mustProxy(t, proxy.Options{BaseURL: mock.URL(), StreamResponseTimeout: 60 * time.Millisecond})
	req := newRequest(t, http.MethodPost, "http://companion.local/v1/default/banks/b/memories/recall", nil)
	rec := httptest.NewRecorder()
	res := p.Forward(rec, req, 0)
	if res.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (timeout must not bound response body)", res.Status)
	}
	if res.Reason != proxy.ReasonNone {
		t.Errorf("reason = %q", res.Reason)
	}
	body := rec.Body.String()
	for _, want := range []string{"data: a", "data: b", "data: c", "data: [DONE]"} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q: %q", want, body)
		}
	}
}

// TestUpstreamStatusPassthrough covers TC-ROUTE-12(c).
func TestUpstreamStatusPassthrough(t *testing.T) {
	mock := testutil.NewMockHindsight()
	defer mock.Close()
	p := mustProxy(t, proxy.Options{BaseURL: mock.URL()})

	for _, status := range []int{http.StatusBadRequest, http.StatusNotFound, http.StatusInternalServerError} {
		mock.SetResponse(testutil.ResponseBehavior{
			Status:  status,
			Headers: map[string]string{"X-Upstream": "yes", "Content-Type": "application/json"},
			Raw:     []byte(`{"upstream":"error-body"}`),
		})
		mock.Reset()
		req := newRequest(t, http.MethodGet, "http://companion.local/v1/default/banks/b/graph", nil)
		rec := httptest.NewRecorder()
		res := p.Forward(rec, req, 0)
		if res.Status != status || res.UpstreamStatus != status {
			t.Errorf("status=%d upstream=%d, want both %d", res.Status, res.UpstreamStatus, status)
		}
		if res.Reason != proxy.ReasonNone {
			t.Errorf("status %d: reason = %q, want empty (upstream status is a pass-through, not a proxy error)", status, res.Reason)
		}
		if rec.Code != status {
			t.Errorf("recorder code = %d, want %d", rec.Code, status)
		}
		if got := rec.Body.String(); got != `{"upstream":"error-body"}` {
			t.Errorf("status %d: body = %q", status, got)
		}
		if rec.Header().Get("X-Upstream") != "yes" {
			t.Errorf("status %d: X-Upstream header lost", status)
		}
	}
}

// TestClientDisconnectCancelsUpstream covers TC-ROUTE-11 at the proxy layer.
func TestClientDisconnectCancelsUpstream(t *testing.T) {
	mock := testutil.NewMockHindsight()
	defer mock.Close()
	mock.SetResponse(testutil.ResponseBehavior{
		SSE:      []string{"chunk0", "chunk1", "chunk2", "chunk3", "chunk4"},
		SSEDelay: 250 * time.Millisecond,
	})

	p := mustProxy(t, proxy.Options{BaseURL: mock.URL()})
	resultCh := make(chan proxy.Result, 1)
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resultCh <- p.Forward(w, r, 0)
	}))
	defer proxySrv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, proxySrv.URL+"/v1/default/banks/b/memories/recall", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	br := bufio.NewReader(resp.Body)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "data:") {
		t.Fatalf("first event line=%q err=%v", line, err)
	}
	cancel()
	_ = resp.Body.Close()

	deadline := time.Now().Add(3 * time.Second)
	for mock.DisconnectedCount() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("upstream did not observe cancellation after client disconnect")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case res := <-resultCh:
		if res.Reason != proxy.ReasonClientCanceled {
			t.Errorf("result reason = %q, want %q", res.Reason, proxy.ReasonClientCanceled)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("proxy handler did not return after client disconnect")
	}
}

// TestCanceledContextReports499 verifies the client-canceled outcome when the
// inbound request context is already canceled before forwarding.
func TestCanceledContextReports499(t *testing.T) {
	mock := testutil.NewMockHindsight()
	defer mock.Close()
	p := mustProxy(t, proxy.Options{BaseURL: mock.URL()})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://companion.local/v1/default/banks/b/graph", nil)
	rec := httptest.NewRecorder()
	res := p.Forward(rec, req, 0)
	if res.Status != proxy.StatusClientClosedRequest {
		t.Errorf("status = %d, want %d", res.Status, proxy.StatusClientClosedRequest)
	}
	if res.Reason != proxy.ReasonClientCanceled {
		t.Errorf("reason = %q, want %q", res.Reason, proxy.ReasonClientCanceled)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("no response body should be written for a canceled client, got %q", rec.Body.String())
	}
}
