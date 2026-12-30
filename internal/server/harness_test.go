package server_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"gopkg.in/yaml.v3"

	"github.com/rafaelkallis/hindsight-oidc/internal/config"
	"github.com/rafaelkallis/hindsight-oidc/internal/obs"
	"github.com/rafaelkallis/hindsight-oidc/internal/oidc"
	"github.com/rafaelkallis/hindsight-oidc/internal/proxy"
	"github.com/rafaelkallis/hindsight-oidc/internal/server"
	"github.com/rafaelkallis/hindsight-oidc/internal/testutil"
)

const (
	testServiceKey = "sk-test-service-key-SECRET"
	testAudience   = "https://memory.int.logarithmus.ch"
	defaultSubject = "user-123"
)

const (
	recallPath       = "/v1/default/banks/user:u1/memories/recall"
	graphPath        = "/v1/default/banks/user:u1/graph"
	memoriesPath     = "/v1/default/banks/user:u1/memories"
	reflectPath      = "/v1/default/banks/user:u1/reflect"
	mentalModelsPath = "/v1/default/banks/user:u1/mental-models"
)

type harness struct {
	t         *testing.T
	oidcMock  *testutil.MockOIDCServer
	hindsight *testutil.MockHindsight
	logs      *testutil.LogCapture
	logger    *slog.Logger
	obs       *obs.Obs
	validator *oidc.Validator
	fwd       *proxy.Proxy
	srv       *server.Server
	httpSrv   *httptest.Server
	client    *http.Client

	issuer     string
	audience   string
	apiKey     string
	cfgPath    string
	configYAML string

	cancel context.Context
	stop   context.CancelFunc

	reloadSink chan os.Signal
	reloadStop chan struct{}
	reloadDone chan struct{}
	reloadMu   sync.Mutex
}

// isolateHarnessEnv removes HINDSIGHT_OIDC_* / HINDSIGHT_API_KEY from the test
// environment so harness configs are deterministic, restoring them on
// cleanup.
func isolateHarnessEnv(t *testing.T) {
	t.Helper()
	saved := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, config.EnvPrefix) || k == config.DefaultAPIKeyEnv {
			saved[k] = v
			_ = os.Unsetenv(k)
		}
	}
	t.Cleanup(func() {
		for k, v := range saved {
			_ = os.Setenv(k, v)
		}
	})
}

func baseConfigYAML(h *harness) string {
	return fmt.Sprintf(`server:
  listen_addr: "127.0.0.1:0"
  read_header_timeout: "5s"
  stream_response_timeout: "300s"
  shutdown_timeout: "5s"
  max_header_bytes: 32768
  max_request_body_bytes: 10485760
  allowed_methods: ["GET", "POST", "PUT", "PATCH", "DELETE"]

oidc:
  issuer_url: %q
  jwks_url: %q
  audiences: [%q]
  jwks_refresh_interval: "15m"
  jwks_min_refresh_cooldown: "10s"
  clock_skew: "30s"

hindsight:
  base_url: %q
  api_key_env: "HINDSIGHT_API_KEY"
  blocked_path_prefixes:
    - "/mcp"
    - "/ui"
    - "/docs"
    - "/redoc"
    - "/openapi.json"

authorization: {}

headers:
  user_id_header: "x-user-id"
  strip_prefixes: ["x-hindsight-"]
  trace_id_header: "x-trace-id"
  trace_id_incoming_headers: ["x-trace-id", "x-request-id", "traceparent"]

observability:
  log_level: "debug"
  metrics_path: "/metrics"
  healthz_path: "/healthz"
  readyz_path: "/readyz"
`, h.issuer, h.oidcMock.JWKSURL(), h.audience, h.hindsight.URL())
}

// newHarness starts mocks, loads the rendered config (after applying mutate to
// the base YAML and call setup before config.Load), and wires the full server
// pipeline behind an httptest server.
func newHarness(t *testing.T, mutate func(string) string, setup func(h *harness)) *harness {
	t.Helper()
	isolateHarnessEnv(t)
	t.Setenv(config.DefaultAPIKeyEnv, testServiceKey)

	h := &harness{
		t:          t,
		oidcMock:   testutil.MustNewMockOIDCServer(nil),
		hindsight:  testutil.NewMockHindsight(),
		logs:       testutil.NewLogCapture(),
		issuer:     "",
		audience:   testAudience,
		apiKey:     testServiceKey,
		reloadSink: make(chan os.Signal, 8),
		reloadStop: make(chan struct{}),
		reloadDone: make(chan struct{}),
	}
	h.issuer = h.oidcMock.URL()
	h.logger = slog.New(h.logs.NewJSONHandler(slog.LevelDebug))

	cfgText := baseConfigYAML(h)
	if mutate != nil {
		cfgText = mutate(cfgText)
	}
	h.configYAML = cfgText
	h.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(h.cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatalf("write harness config: %v", err)
	}

	if setup != nil {
		setup(h)
	}

	cfg, err := config.Load(h.cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v\n%s", err, cfgText)
	}

	h.cancel, h.stop = context.WithCancel(context.Background())
	reg := prometheus.NewRegistry()
	h.obs = obs.New(reg, h.logger)
	h.validator = oidc.New(h.cancel, oidc.Options{
		IssuerURL:              cfg.OIDC.IssuerURL,
		JWKSURL:                cfg.OIDC.JWKSURL,
		Audiences:              cfg.OIDC.Audiences,
		JWKSRefreshInterval:    cfg.OIDC.JWKSRefreshInterval.Duration,
		JWKSMinRefreshCooldown: cfg.OIDC.JWKSMinRefreshCooldown.Duration,
		ClockSkew:              cfg.OIDC.ClockSkew.Duration,
	}, h.logger)

	h.fwd, err = proxy.New(proxy.Options{
		BaseURL:               cfg.Hindsight.BaseURL,
		StreamResponseTimeout: cfg.Server.StreamResponseTimeout.Duration,
		Logger:                h.logger,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	rc, err := server.BuildRuntimeConfig(cfg, h.validator, h.logger)
	if err != nil {
		t.Fatalf("BuildRuntimeConfig: %v", err)
	}
	h.srv = server.New(rc, h.fwd, h.obs, server.Options{
		HealthzPath: cfg.Observability.HealthzPath,
		ReadyzPath:  cfg.Observability.ReadyzPath,
		MetricsPath: cfg.Observability.MetricsPath,
		Logger:      h.logger,
	})
	h.httpSrv = httptest.NewServer(h.obs.Middleware(h.srv.Handler()))
	h.client = &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Mirror main's readiness gauge poll.
	gaugeStop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-gaugeStop:
				return
			case <-h.cancel.Done():
				return
			case <-ticker.C:
				if h.validator.Ready() {
					h.obs.SetReady(true)
					return
				}
			}
		}
	}()

	// SIGHUP reload watcher mirroring cmd/companion/main.go.
	signal.Notify(h.reloadSink, syscall.SIGHUP)
	go func() {
		defer close(h.reloadDone)
		for {
			select {
			case <-h.reloadStop:
				return
			case <-h.reloadSink:
				h.reloadMu.Lock()
				cfg, err := config.Load(h.cfgPath)
				if err != nil {
					h.reloadMu.Unlock()
					h.logger.Error("configuration reload failed; keeping previous config", "error", err)
					continue
				}
				rc, err := server.BuildRuntimeConfig(cfg, h.validator, h.logger)
				if err != nil {
					h.reloadMu.Unlock()
					h.logger.Error("configuration reload failed; keeping previous config", "error", err)
					continue
				}
				h.srv.SetConfig(rc)
				h.reloadMu.Unlock()
				h.logger.Info("configuration reloaded")
			}
		}
	}()

	t.Cleanup(func() {
		signal.Stop(h.reloadSink)
		close(gaugeStop)
		close(h.reloadStop)
		<-h.reloadDone
		h.httpSrv.CloseClientConnections()
		h.httpSrv.Close()
		h.stop()
		h.validator.Close()
		h.hindsight.Close()
		h.oidcMock.Close()
	})
	return h
}

func newReadyHarness(t *testing.T, mutate func(string) string) *harness {
	t.Helper()
	h := newHarness(t, mutate, nil)
	h.waitReady()
	return h
}

func (h *harness) waitReady() {
	h.t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for {
		resp, err := h.client.Get(h.httpSrv.URL + "/readyz")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("companion did not become ready:\n%s", h.logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// --- configuration helpers ---

func yamlAuthorizationWithRoutes(routes []config.Route) string {
	b, err := yaml.Marshal(map[string]any{
		"authorization": map[string]any{"routes": routes},
	})
	if err != nil {
		panic(err)
	}
	return strings.TrimRight(string(b), "\n")
}

func withRoutes(routes ...config.Route) func(string) string {
	return func(cfg string) string {
		return strings.Replace(cfg, "authorization: {}", yamlAuthorizationWithRoutes(routes), 1)
	}
}

func appendDefaultRoutes(extra ...config.Route) []config.Route {
	routes := config.DefaultRoutes()
	return append(routes, extra...)
}

// reloadConfig atomically rewrites the harness config file and sends SIGHUP
// to the harness's reload watcher. writeMu guards the file so rewriters don't
// interleave.
func (h *harness) writeConfigFile(t *testing.T, yamlText string) {
	t.Helper()
	h.reloadMu.Lock()
	defer h.reloadMu.Unlock()
	if err := os.WriteFile(h.cfgPath, []byte(yamlText), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

func (h *harness) sendSIGHUP() {
	h.reloadSink <- syscall.SIGHUP
}

// waitForReloadLog waits until n "configuration reloaded" entries appear.
func (h *harness) waitForReloadLog(n int, timeout time.Duration) {
	h.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		count := 0
		entries, err := h.logs.Entries()
		if err == nil {
			for _, e := range entries {
				if e["msg"] == "configuration reloaded" {
					count++
				}
			}
		}
		if count >= n {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("timed out waiting for %d reload logs; logs:\n%s", n, h.logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// --- token minting ---

func (h *harness) mint(mutate func(*testutil.TokenOptions)) string {
	opts := testutil.TokenOptions{
		Issuer:   h.issuer,
		Audience: []string{h.audience},
		Subject:  defaultSubject,
	}
	if mutate != nil {
		mutate(&opts)
	}
	return h.oidcMock.MustMintTokenFor("", opts)
}

func withScope(scope string) func(*testutil.TokenOptions) {
	return func(o *testutil.TokenOptions) {
		if scope != "" {
			o.Extra = map[string]any{"scope": scope}
		}
	}
}

func (h *harness) readToken() string  { return h.mint(withScope("openid memory:read")) }
func (h *harness) writeToken() string { return h.mint(withScope("openid memory:write")) }
func (h *harness) bothToken() string {
	return h.mint(withScope("openid memory:read memory:write"))
}
func (h *harness) noScopeToken() string { return h.mint(nil) }

// --- HTTP helpers ---

func cloneHeader(hdr http.Header) http.Header {
	if hdr == nil {
		return http.Header{}
	}
	out := make(http.Header, len(hdr))
	for k, vv := range hdr {
		out[k] = append([]string(nil), vv...)
	}
	return out
}

func readAllString(t *testing.T, r io.Reader) string {
	t.Helper()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

func (h *harness) request(t *testing.T, ctx context.Context, method, path string, body []byte, headers http.Header) *http.Response {
	t.Helper()
	var br io.Reader
	if body != nil {
		br = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, h.httpSrv.URL+path, br)
	if err != nil {
		t.Fatalf("NewRequest(%s %s): %v", method, path, err)
	}
	for k, vv := range headers {
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatalf("client.Do(%s %s): %v", method, path, err)
	}
	return resp
}

// call sends an authenticated (when token != "") request and returns the
// response with its body fully read.
func (h *harness) call(t *testing.T, method, path, token string, body []byte, headers http.Header) (*http.Response, string) {
	t.Helper()
	hdr := cloneHeader(headers)
	if token != "" {
		hdr.Set("Authorization", "Bearer "+token)
	}
	if body != nil && hdr.Get("Content-Type") == "" && (method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch) {
		hdr.Set("Content-Type", "application/json")
	}
	resp := h.request(t, t.Context(), method, path, body, hdr)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, string(raw)
}

func (h *harness) callUnauth(t *testing.T, method, path string) (*http.Response, string) {
	return h.call(t, method, path, "", nil, nil)
}

type rawResponse struct {
	Status int
	Header http.Header
	Body   string
}

// rawExchange performs a raw HTTP/1.1 request over a TCP connection and
// returns the parsed response. It supports methods and headers that Go's
// http.Client refuses or normalizes (CONNECT, Connection-named hop headers).
func (h *harness) rawExchange(t *testing.T, raw string, timeout time.Duration) rawResponse {
	t.Helper()
	addr := h.httpSrv.Listener.Addr().String()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatalf("write raw request: %v", err)
	}
	method := strings.Fields(strings.SplitN(raw, "\r\n", 2)[0])[0]
	req := &http.Request{Method: method}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read raw response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return rawResponse{Status: resp.StatusCode, Header: resp.Header.Clone(), Body: string(body)}
}

// --- access log + metrics helpers ---

func (h *harness) accessEntries() []testutil.LogEntry {
	entries, err := h.logs.Entries()
	if err != nil {
		return nil
	}
	out := make([]testutil.LogEntry, 0, len(entries))
	for _, e := range entries {
		if e["msg"] == "access" {
			out = append(out, e)
		}
	}
	return out
}

func (h *harness) waitNewAccess(t *testing.T, baseline, want int, timeout time.Duration) []testutil.LogEntry {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		entries := h.accessEntries()
		if len(entries)-baseline >= want {
			return entries[baseline:]
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d new access entries (baseline %d, have %d):\n%s",
				want, baseline, len(entries), h.logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// waitOneAccess returns the single access entry produced by a just-completed
// request (call accessCount before the request).
func (h *harness) waitOneAccess(t *testing.T, baseline int) testutil.LogEntry {
	t.Helper()
	entries := h.waitNewAccess(t, baseline, 1, 3*time.Second)
	return entries[0]
}

func (h *harness) scrapeMetrics(t *testing.T) []testutil.MetricFamily {
	t.Helper()
	return testutil.NewMetricsScraper(h.httpSrv.URL + "/metrics").MustScrape(t)
}

func metricValue(fams []testutil.MetricFamily, name string, labels map[string]string) float64 {
	v, ok := testutil.Sample(fams, name, labels)
	if !ok {
		return 0
	}
	return v
}

func (h *harness) authFailureCount(t *testing.T, reason string) float64 {
	t.Helper()
	return metricValue(h.scrapeMetrics(t), obs.MetricAuthFailures, map[string]string{"reason": reason})
}

func (h *harness) authzFailureCount(t *testing.T, reason string) float64 {
	t.Helper()
	return metricValue(h.scrapeMetrics(t), obs.MetricAuthzFailures, map[string]string{"reason": reason})
}

// --- small assertion helpers ---

func mustJSONField(t *testing.T, body string, key string) any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("body is not JSON (%v): %q", err, body)
	}
	return m[key]
}

func assertJSONError(t *testing.T, resp *http.Response, body, reason string, status int) {
	t.Helper()
	if resp.StatusCode != status {
		t.Fatalf("status = %d, want %d (body=%q)", resp.StatusCode, status, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if want := `{"error":"` + reason + `"}`; body != want {
		t.Errorf("body = %q, want %q", body, want)
	}
}

func assertHeaderValues(t *testing.T, hdr http.Header, name string, want []string) {
	t.Helper()
	got := hdr.Values(name)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("header %s = %v, want %v", name, got, want)
	}
}

func headerMap(pairs ...string) http.Header {
	hdr := http.Header{}
	for i := 0; i+1 < len(pairs); i += 2 {
		hdr.Add(pairs[i], pairs[i+1])
	}
	return hdr
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", msg)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
