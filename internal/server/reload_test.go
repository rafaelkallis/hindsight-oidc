package server_test

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rafaelkallis/hindsight-oidc/internal/config"
	"github.com/rafaelkallis/hindsight-oidc/internal/obs"
	"github.com/rafaelkallis/hindsight-oidc/internal/testutil"
)

func logMsgCount(h *harness, msg string) int {
	entries, err := h.logs.Entries()
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if e["msg"] == msg {
			n++
		}
	}
	return n
}

func waitForLogMsgCount(t *testing.T, h *harness, msg string, n int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if logMsgCount(h, msg) >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d %q logs; logs:\n%s", n, msg, h.logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TC-CONFIG-07: SIGHUP reload swaps config atomically; an in-flight SSE stream
// completes with the old snapshot, subsequent requests see the new one.
func TestTCConfig07SIGHUPReloadAtomicSwap(t *testing.T) {
	h := newReadyHarness(t, func(cfg string) string {
		return replaceLine(cfg, `allowed_methods: ["GET", "POST", "PUT", "PATCH", "DELETE"]`, `allowed_methods: ["GET", "POST", "PATCH", "DELETE"]`)
	})
	readTok := h.readToken()
	writeTok := h.writeToken()
	if resp, _ := h.callUnauth(t, http.MethodGet, "/readyz"); resp.StatusCode != http.StatusOK {
		t.Fatal("harness not ready")
	}

	// Pre-reload baseline assertions.
	if resp, body := h.call(t, http.MethodGet, graphPath, readTok, nil, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("pre-reload GET graph = %d %q", resp.StatusCode, body)
	}
	if resp, body := h.call(t, http.MethodPut, mentalModelsPath+"/mm-1", writeTok, []byte(`{"n":"x"}`), nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("pre-reload PUT = %d %q, want 405 (allowed_methods excludes PUT)", resp.StatusCode, body)
	}
	if resp, body := h.call(t, http.MethodGet, "/v1/default/banks/user:u1/config", readTok, nil, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("pre-reload config route = %d %q, want 403", resp.StatusCode, body)
	}
	if resp, body := h.call(t, http.MethodGet, "/v1/blocked-reload/foo", readTok, nil, nil); resp.StatusCode != http.StatusForbidden || mustJSONField(t, body, "error") != obs.ReasonRouteNotAllowed {
		t.Fatalf("pre-reload reload-blocked path = %d %q, want 403 route_not_allowed", resp.StatusCode, body)
	}
	// Custom strip prefix is not yet configured: header reaches upstream.
	upstreamBefore := h.hindsight.RecordedCount()
	if resp, body := h.call(t, http.MethodGet, graphPath, readTok, nil, headerMap("X-Custom-Strip-Foo", "bar")); resp.StatusCode != http.StatusOK {
		t.Fatalf("pre-reload strip request = %d %q", resp.StatusCode, body)
	}
	rec := h.upstreamRecord(t, upstreamBefore+1)
	assertHeaderValues(t, rec.Header, "X-Custom-Strip-Foo", []string{"bar"})

	// Start an active SSE stream that must complete with the old snapshot.
	streamReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		h.httpSrv.URL+recallPath+"?sse=1&sse_delay=100ms", nil)
	if err != nil {
		t.Fatal(err)
	}
	streamReq.Header.Set("Authorization", "Bearer "+readTok)
	streamResp, err := h.client.Do(streamReq)
	if err != nil {
		t.Fatalf("start stream: %v", err)
	}
	defer streamResp.Body.Close()
	if streamResp.StatusCode != http.StatusOK {
		t.Fatalf("stream status = %d", streamResp.StatusCode)
	}
	br := bufio.NewReader(streamResp.Body)
	firstLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(firstLine, "data:") {
		t.Fatalf("stream first line = %q err=%v", firstLine, err)
	}

	// Build the new configuration: allowed methods include PUT again, routes
	// drop GET graph, add GET config and PUT mental-model, new blocked prefix,
	// new strip prefix.
	newRoutes := make([]config.Route, 0, len(config.DefaultRoutes())+2)
	for _, r := range config.DefaultRoutes() {
		if len(r.Methods) == 1 && r.Methods[0] == http.MethodGet && r.Path == "/v1/default/banks/{bank_id}/graph" {
			continue // remove
		}
		newRoutes = append(newRoutes, r)
	}
	newRoutes = append(newRoutes,
		config.Route{Methods: []string{http.MethodGet}, Path: "/v1/default/banks/{bank_id}/config", Scope: "memory:read"},
		config.Route{Methods: []string{http.MethodPut}, Path: "/v1/default/banks/{bank_id}/mental-models/{mental_model_id}", Scope: "memory:write"},
	)
	newCfg := h.configYAML
	newCfg = replaceLine(newCfg, `allowed_methods: ["GET", "POST", "PATCH", "DELETE"]`, `allowed_methods: ["GET", "POST", "PUT", "PATCH", "DELETE"]`)
	newCfg = strings.Replace(newCfg, "authorization: {}", yamlAuthorizationWithRoutes(newRoutes), 1)
	newCfg = replaceLine(newCfg, "    - \"/openapi.json\"", "    - \"/openapi.json\"\n    - \"/v1/blocked-reload\"")
	newCfg = replaceLine(newCfg, `strip_prefixes: ["x-hindsight-"]`, `strip_prefixes: ["x-hindsight-", "x-custom-strip-"]`)

	h.writeConfigFile(t, newCfg)
	h.sendSIGHUP()
	h.waitForReloadLog(1, 3*time.Second)

	// The in-flight stream completes uninterrupted with the old snapshot.
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read rest of in-flight stream after reload: %v", err)
	}
	whole := firstLine + string(rest)
	for i := 0; i < 5; i++ {
		if !strings.Contains(whole, fmt.Sprintf("data: {\"type\":\"recall\",\"content\":\"chunk %d\"}", i)) {
			t.Errorf("in-flight stream missing chunk %d: %q", i, whole)
		}
	}
	if !strings.Contains(whole, "data: [DONE]") {
		t.Errorf("in-flight stream missing [DONE]: %q", whole)
	}
	waitForLogMsgCount(t, h, "configuration reloaded", 1, 2*time.Second)

	// Added route allowed.
	if resp, body := h.call(t, http.MethodGet, "/v1/default/banks/user:u1/config", readTok, nil, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("post-reload added route = %d %q, want 200", resp.StatusCode, body)
	} else if rec := h.upstreamRecord(t, h.hindsight.RecordedCount()); rec.Path != "/v1/default/banks/user:u1/config" {
		t.Errorf("added route upstream path = %q", rec.Path)
	}
	// Removed route denied.
	if resp, body := h.call(t, http.MethodGet, graphPath, readTok, nil, nil); resp.StatusCode != http.StatusForbidden ||
		mustJSONField(t, body, "error") != obs.ReasonRouteNotAllowed {
		t.Errorf("post-reload removed route = %d %q, want 403 route_not_allowed", resp.StatusCode, body)
	}
	// New blocked prefix denied.
	if resp, body := h.call(t, http.MethodGet, "/v1/blocked-reload/foo", readTok, nil, nil); resp.StatusCode != http.StatusForbidden ||
		mustJSONField(t, body, "error") != obs.ReasonPathBlocked {
		t.Errorf("post-reload new blocked prefix = %d %q, want 403 path_blocked", resp.StatusCode, body)
	}
	// New methods allowed: PUT is now accepted and routed.
	if resp, body := h.call(t, http.MethodPut, mentalModelsPath+"/mm-1", writeTok, []byte(`{"n":"x"}`), nil); resp.StatusCode != http.StatusOK {
		t.Errorf("post-reload PUT = %d %q, want 200", resp.StatusCode, body)
	}
	// New strip prefix applied.
	before := h.hindsight.RecordedCount()
	if resp, body := h.call(t, http.MethodGet, "/v1/default/banks/user:u1/config", readTok, nil, headerMap("X-Custom-Strip-Foo", "bar", "X-Benign", "keep")); resp.StatusCode != http.StatusOK {
		t.Errorf("post-reload strip request = %d %q", resp.StatusCode, body)
	}
	rec = h.upstreamRecord(t, before+1)
	for name := range rec.Header {
		if strings.HasPrefix(strings.ToLower(name), "x-custom-strip-") {
			t.Errorf("strip header %s reached upstream after reload", name)
		}
	}
	assertHeaderValues(t, rec.Header, "X-Benign", []string{"keep"})
}

// TC-CONFIG-08: invalid reloads are rejected safely while the previous config
// stays active.
func TestTCConfig08InvalidReloadSafe(t *testing.T) {
	h := newReadyHarness(t, nil)
	readTok := h.readToken()
	writeTok := h.writeToken()
	if resp, body := h.call(t, http.MethodGet, graphPath, readTok, nil, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("baseline GET graph = %d %q", resp.StatusCode, body)
	}

	invalidConfigs := []struct {
		name string
		cfg  string
	}{
		{
			"malformed YAML",
			"server:\n  listen_addr: [unclosed\n",
		},
		{
			"unknown field",
			h.configYAML + "\nunknown_key: 1\n",
		},
		{
			"invalid route value",
			strings.Replace(h.configYAML, "authorization: {}",
				yamlAuthorizationWithRoutes([]config.Route{
					{Methods: []string{"GET"}, Path: "v1/no-leading-slash", Scope: "memory:read"},
				}), 1),
		},
	}

	for i, tc := range invalidConfigs {
		t.Run(tc.name, func(t *testing.T) {
			h.writeConfigFile(t, tc.cfg)
			h.sendSIGHUP()
			waitForLogMsgCount(t, h, "configuration reload failed; keeping previous config", i+1, 3*time.Second)
		})
	}

	// Previous config is still fully active.
	if resp, body := h.call(t, http.MethodGet, graphPath, readTok, nil, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("previous route after invalid reloads = %d %q, want 200", resp.StatusCode, body)
	}
	if resp, body := h.call(t, http.MethodPost, memoriesPath, writeTok, nil, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("previous write route after invalid reloads = %d %q, want 200", resp.StatusCode, body)
	}
	if resp, body := h.call(t, http.MethodGet, "/v1/default/banks/user:u1/config", readTok, nil, nil); resp.StatusCode != http.StatusForbidden ||
		mustJSONField(t, body, "error") != obs.ReasonRouteNotAllowed {
		t.Errorf("config route unexpectedly allowed after invalid reload: %d %q", resp.StatusCode, body)
	}
	if resp, body := h.call(t, http.MethodGet, "/mcp", readTok, nil, nil); resp.StatusCode != http.StatusForbidden ||
		mustJSONField(t, body, "error") != obs.ReasonPathBlocked {
		t.Errorf("blocked prefix no longer enforced: %d %q", resp.StatusCode, body)
	}
	before := h.hindsight.RecordedCount()
	if resp, body := h.call(t, http.MethodGet, graphPath, readTok, nil, headerMap("x-hindsight-foo", "bar")); resp.StatusCode != http.StatusOK {
		t.Errorf("strip check request = %d %q", resp.StatusCode, body)
	}
	rec := h.upstreamRecord(t, before+1)
	if vals := rec.HeaderValues("X-Hindsight-Foo"); len(vals) != 0 {
		t.Errorf("strip prefix stopped being applied after invalid reload: %v", vals)
	}
	if resp, _ := h.callUnauth(t, http.MethodGet, "/readyz"); resp.StatusCode != http.StatusOK {
		t.Errorf("/readyz after invalid reloads = %d, want 200", resp.StatusCode)
	}

	// A valid reload afterwards is applied cleanly (process stayed up).
	fixed := strings.Replace(h.configYAML, "authorization: {}",
		yamlAuthorizationWithRoutes(appendDefaultRoutes(config.Route{
			Methods: []string{http.MethodGet},
			Path:    "/v1/default/banks/{bank_id}/config",
			Scope:   "memory:read",
		})), 1)
	h.writeConfigFile(t, fixed)
	h.sendSIGHUP()
	h.waitForReloadLog(1, 3*time.Second)
	if resp, body := h.call(t, http.MethodGet, "/v1/default/banks/user:u1/config", readTok, nil, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("valid reload after failures not applied: %d %q", resp.StatusCode, body)
	}
}

// TC-CONFIG-09: reload preserves the OIDC validator/JWKS cache and does not
// apply restart-only fields.
func TestTCConfig09ReloadPreservesValidatorRestartOnlyFields(t *testing.T) {
	h := newReadyHarness(t, nil)
	readTok := h.readToken()
	fetchesBefore := h.oidcMock.Requests.Count()
	upstreamBefore := h.hindsight.RecordedCount()

	// Build a new config that changes both reloadable fields (adds a route)
	// and restart-only fields (oidc.audiences, hindsight.base_url,
	// server.listen_addr).
	newRoutes := appendDefaultRoutes(config.Route{
		Methods: []string{http.MethodGet},
		Path:    "/v1/default/banks/{bank_id}/config",
		Scope:   "memory:read",
	})
	unused := fmt.Sprintf("http://127.0.0.1:%d", testutil.MustFreePort())
	newCfg := h.configYAML
	newCfg = strings.Replace(newCfg, "authorization: {}", yamlAuthorizationWithRoutes(newRoutes), 1)
	newCfg = replaceLine(newCfg, fmt.Sprintf("  audiences: [%q]", testAudience), `  audiences: ["https://new-audience.example"]`)
	newCfg = setBaseURL(newCfg, unused)
	newCfg = replaceLine(newCfg, `listen_addr: "127.0.0.1:0"`, `listen_addr: ":1"`)

	h.writeConfigFile(t, newCfg)
	h.sendSIGHUP()
	h.waitForReloadLog(1, 3*time.Second)

	// The validator and its cached JWKS are shared across reloads: no refetch.
	if got := h.oidcMock.Requests.Count(); got != fetchesBefore {
		t.Errorf("JWKS refetched during reload: %d -> %d (validator/cache must be preserved)", fetchesBefore, got)
	}
	if resp, _ := h.callUnauth(t, http.MethodGet, "/readyz"); resp.StatusCode != http.StatusOK {
		t.Errorf("/readyz after reload = %d, want 200", resp.StatusCode)
	}

	// Startup audience still accepted.
	if resp, body := h.call(t, http.MethodGet, graphPath, readTok, nil, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("startup-audience token after reload = %d %q, want 200 (oidc.* is restart-only)", resp.StatusCode, body)
	}
	// New audience from the reloaded file is NOT applied until restart.
	newAudTok := h.mint(func(o *testutil.TokenOptions) {
		o.Audience = []string{"https://new-audience.example"}
		o.Extra = map[string]any{"scope": "openid memory:read"}
	})
	if resp, body := h.call(t, http.MethodGet, graphPath, newAudTok, nil, nil); resp.StatusCode != http.StatusUnauthorized ||
		mustJSONField(t, body, "error") != obs.ReasonAudienceMismatch {
		t.Errorf("reloaded audience unexpectedly applied: %d %q", resp.StatusCode, body)
	}
	// base_url change is restart-only: traffic still goes to the original
	// upstream mock (not the unused port, which would 502).
	if n := h.hindsight.RecordedCount(); n < upstreamBefore+1 {
		t.Errorf("original upstream not used after reload (recorded=%d, want >= %d)", n, upstreamBefore+1)
	}

	// Reloadable route IS applied with the old-audience token.
	if resp, body := h.call(t, http.MethodGet, "/v1/default/banks/user:u1/config", readTok, nil, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("reloadable route after reload = %d %q, want 200", resp.StatusCode, body)
	}
	// listen_addr change is restart-only; the existing listener still serves.
	if resp, _ := h.callUnauth(t, http.MethodGet, "/healthz"); resp.StatusCode != http.StatusOK {
		t.Errorf("/healthz after reload = %d, want 200", resp.StatusCode)
	}
}
