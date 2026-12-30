package server_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rafaelkallis/hindsight-oidc/internal/config"
	"github.com/rafaelkallis/hindsight-oidc/internal/obs"
	"github.com/rafaelkallis/hindsight-oidc/internal/testutil"
)

func assert403(t *testing.T, resp *http.Response, body, reason string) {
	t.Helper()
	assertJSONError(t, resp, body, reason, http.StatusForbidden)
}

func assertInsufficientScope(t *testing.T, resp *http.Response, body, requiredScope string) {
	t.Helper()
	assert403(t, resp, body, obs.ReasonInsufficientScope)
	assertHeaderValues(t, resp.Header, "WWW-Authenticate",
		[]string{`Bearer error="insufficient_scope", scope="` + requiredScope + `"`})
}

// TC-SCOPE-01: read operation with memory:read is allowed.
func TestTCScope01ReadAllowed(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.mint(withScope("openid memory:read"))

	resp, body := h.call(t, http.MethodPost, recallPath, tok, []byte(`{}`), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%q, want 200", resp.StatusCode, body)
	}
	recs := h.hindsight.WaitForRequests(1, time.Second)
	if len(recs) != 1 || recs[0].Method != http.MethodPost || recs[0].Path != recallPath {
		t.Fatalf("upstream request = %+v, want POST %s", recs, recallPath)
	}
}

// TC-SCOPE-02: read operation missing scope claim fails closed.
func TestTCScope02MissingScopeClaim(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.noScopeToken()

	resp, body := h.call(t, http.MethodPost, recallPath, tok, []byte(`{}`), nil)
	assertInsufficientScope(t, resp, body, "memory:read")
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times, want 0", n)
	}
	if got := h.authzFailureCount(t, obs.ReasonInsufficientScope); got != 1 {
		t.Errorf("authz_failures{insufficient_scope} = %v, want 1", got)
	}
}

// TC-SCOPE-03: write-only token denied on read operations (no implication).
func TestTCScope03WriteOnlyDeniedOnRead(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.writeToken()

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, graphPath},
		{http.MethodPost, recallPath},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			resp, body := h.call(t, tc.method, tc.path, tok, nil, nil)
			assertInsufficientScope(t, resp, body, "memory:read")
		})
	}
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times, want 0", n)
	}
}

// TC-SCOPE-04: write operation with memory:write is allowed.
func TestTCScope04WriteAllowed(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.writeToken()

	resp, body := h.call(t, http.MethodPost, memoriesPath, tok, []byte(`{"content":"hi"}`), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%q, want 200", resp.StatusCode, body)
	}
	if n := h.hindsight.RecordedCount(); n != 1 {
		t.Fatalf("upstream calls = %d, want 1", n)
	}
}

// TC-SCOPE-05: read-only token denied on write operations.
func TestTCScope05ReadOnlyDeniedOnWrite(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.readToken()

	cases := []struct {
		name   string
		method string
		path   string
	}{
		{"retain", http.MethodPost, memoriesPath},
		{"delete memory", http.MethodDelete, memoriesPath + "/mem-1"},
		{"clear memories", http.MethodDelete, memoriesPath},
		{"create mental model", http.MethodPost, mentalModelsPath},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := h.call(t, tc.method, tc.path, tok, nil, nil)
			assertInsufficientScope(t, resp, body, "memory:write")
		})
	}
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times, want 0", n)
	}
}

// TC-SCOPE-06: POST recall is read-authorized.
func TestTCScope06RecallIsRead(t *testing.T) {
	h := newReadyHarness(t, nil)
	readTok := h.readToken()
	writeTok := h.writeToken()

	resp, body := h.call(t, http.MethodPost, recallPath, readTok, []byte(`{}`), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("read token recall status = %d body=%q, want 200", resp.StatusCode, body)
	}
	before := h.hindsight.RecordedCount()
	resp, body = h.call(t, http.MethodPost, recallPath, writeTok, []byte(`{}`), nil)
	assertInsufficientScope(t, resp, body, "memory:read")
	if n := h.hindsight.RecordedCount(); n != before {
		t.Fatalf("write-only recall reached upstream")
	}
}

// TC-SCOPE-07: scope claim parsing shapes.
func TestTCScope07ScopeClaimShapes(t *testing.T) {
	h := newReadyHarness(t, nil)

	cases := []struct {
		name       string
		extra      map[string]any
		readAllow  bool
		writeAllow bool
	}{
		{
			"space-delimited both",
			map[string]any{"scope": "openid memory:read memory:write"},
			true, true,
		},
		{
			"array scp read only",
			map[string]any{"scp": []string{"memory:read"}},
			true, false,
		},
		{
			"union of scope and scp",
			map[string]any{"scope": "memory:read", "scp": []string{"memory:write"}},
			true, true,
		},
		{
			"unknown scopes ignored",
			map[string]any{"scope": "openid profile email"},
			false, false,
		},
		{
			"partial name does not satisfy",
			map[string]any{"scope": "memory:readonly"},
			false, false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := h.mint(func(o *testutil.TokenOptions) {
				o.Extra = tc.extra
			})
			// read operation
			resp, body := h.call(t, http.MethodGet, graphPath, tok, nil, nil)
			if tc.readAllow {
				if resp.StatusCode != http.StatusOK {
					t.Errorf("GET graph status = %d body=%q, want 200", resp.StatusCode, body)
				}
			} else {
				assertInsufficientScope(t, resp, body, "memory:read")
			}
			// write operation
			resp, body = h.call(t, http.MethodPost, memoriesPath, tok, []byte(`{}`), nil)
			if tc.writeAllow {
				if resp.StatusCode != http.StatusOK {
					t.Errorf("POST memories status = %d body=%q, want 200", resp.StatusCode, body)
				}
			} else {
				assertInsufficientScope(t, resp, body, "memory:write")
			}
		})
	}
}

// TC-SCOPE-08: missing scope claim fails closed on every route; observability
// endpoints remain auth-bypass only.
func TestTCScope08MissingScopeFailClosed(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.noScopeToken()

	checks := []struct {
		method string
		path   string
		scope  string
	}{
		{http.MethodPost, recallPath, "memory:read"},
		{http.MethodPost, memoriesPath, "memory:write"},
		{http.MethodGet, graphPath, "memory:read"},
		{http.MethodGet, mentalModelsPath, "memory:read"},
	}
	for _, tc := range checks {
		resp, body := h.call(t, tc.method, tc.path, tok, nil, nil)
		assertInsufficientScope(t, resp, body, tc.scope)
	}
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times, want 0", n)
	}

	if resp, _ := h.callUnauth(t, http.MethodGet, "/healthz"); resp.StatusCode != http.StatusOK {
		t.Errorf("/healthz = %d", resp.StatusCode)
	}
	if resp, _ := h.callUnauth(t, http.MethodGet, "/metrics"); resp.StatusCode != http.StatusOK {
		t.Errorf("/metrics = %d", resp.StatusCode)
	}
}

// TC-SCOPE-09/10: unknown routes and bank-collection endpoints default-deny.
func TestTCScope09And10UnknownRoutesDenied(t *testing.T) {
	h := newReadyHarness(t, nil)
	tok := h.bothToken()

	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/default/banks"},
		{http.MethodPost, "/v1/default/banks"},
		{http.MethodGet, "/v1/default/banks/user:u1"},
		{http.MethodPatch, "/v1/default/banks/user:u1/config"},
		{http.MethodGet, "/v1/default/banks/user:u1/knowledge-base"},
		{http.MethodGet, "/v1/other"},
		{http.MethodPost, "/v1/default/banks/user:u1/memories/recall/extra"},
		{http.MethodGet, "/v1/default/banks/user:u1/auditx"},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			resp, body := h.call(t, tc.method, tc.path, tok, nil, nil)
			assert403(t, resp, body, obs.ReasonRouteNotAllowed)
		})
	}
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times on denied routes, want 0", n)
	}
	if got := h.authzFailureCount(t, obs.ReasonRouteNotAllowed); got != float64(len(cases)) {
		t.Errorf("authz_failures{route_not_allowed} = %v, want %d", got, len(cases))
	}

	// Spec conflict note: TC-SCOPE-09 lists the knowledge-base path with a
	// trailing slash, but FR-4.3/TC-ROUTE-04 require fail-closed path
	// canonicalization (empty segment) BEFORE authz, so the trailing-slash
	// spelling yields 400 invalid_path. Both behaviors are pinned here.
	t.Run("trailing slash rejected as invalid_path per FR-4.3", func(t *testing.T) {
		resp, body := h.call(t, http.MethodGet, "/v1/default/banks/user:u1/knowledge-base/", tok, nil, nil)
		assertJSONError(t, resp, body, "invalid_path", http.StatusBadRequest)
	})
}

// TC-SCOPE-11: every default route enforces its configured scope.
func TestTCScope11RouteTableCoverage(t *testing.T) {
	h := newReadyHarness(t, nil)
	readTok := h.readToken()
	writeTok := h.writeToken()

	expectedUpstream := 0
	for _, rule := range config.DefaultRoutes() {
		rule := rule
		t.Run(rule.Scope+" "+rule.Methods[0]+" "+rule.Path, func(t *testing.T) {
			path := concretePath(rule.Path)
			method := rule.Methods[0]
			allowedTok, deniedTok := readTok, writeTok
			if rule.Scope != "memory:read" {
				allowedTok, deniedTok = writeTok, readTok
			}

			resp, body := h.call(t, method, path, allowedTok, nil, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("matching scope: status = %d body=%q, want 200", resp.StatusCode, body)
			}
			expectedUpstream++
			if got := h.hindsight.RecordedCount(); got != expectedUpstream {
				t.Fatalf("upstream calls = %d, want %d after allowed request", got, expectedUpstream)
			}

			resp, body = h.call(t, method, path, deniedTok, nil, nil)
			assertInsufficientScope(t, resp, body, rule.Scope)
			if got := h.hindsight.RecordedCount(); got != expectedUpstream {
				t.Fatalf("denied request reached upstream (calls=%d want %d)", got, expectedUpstream)
			}
		})
	}
}

func concretePath(pattern string) string {
	replacer := strings.NewReplacer(
		"{bank_id}", "user:u1",
		"{memory_id}", "mem-1",
		"{mental_model_id}", "mm-1",
		"{operation_id}", "op-1",
		"*", "export",
	)
	return replacer.Replace(pattern)
}

// TC-SCOPE-12: pattern and ordering semantics at the server level.
func TestTCScope12PatternSemantics(t *testing.T) {
	h := newReadyHarness(t, nil)
	readTok := h.readToken()
	writeTok := h.writeToken()
	bothTok := h.bothToken()

	t.Run("POST recall matches read rule", func(t *testing.T) {
		resp, body := h.call(t, http.MethodPost, recallPath, readTok, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d body=%q", resp.StatusCode, body)
		}
		resp, body = h.call(t, http.MethodPost, recallPath, writeTok, nil, nil)
		assertInsufficientScope(t, resp, body, "memory:read")
	})
	t.Run("GET memory matches read rule", func(t *testing.T) {
		resp, body := h.call(t, http.MethodGet, memoriesPath+"/abc", readTok, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d body=%q", resp.StatusCode, body)
		}
	})
	t.Run("DELETE memory matches write rule", func(t *testing.T) {
		resp, body := h.call(t, http.MethodDelete, memoriesPath+"/abc", writeTok, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d body=%q", resp.StatusCode, body)
		}
		resp, body = h.call(t, http.MethodDelete, memoriesPath+"/abc", readTok, nil, nil)
		assertInsufficientScope(t, resp, body, "memory:write")
	})
	t.Run("audit wildcard matches prefix and suffix", func(t *testing.T) {
		for _, p := range []string{
			"/v1/default/banks/user:u1/audit",
			"/v1/default/banks/user:u1/audit/export",
			"/v1/default/banks/user:u1/audit/a/b",
		} {
			resp, body := h.call(t, http.MethodGet, p, readTok, nil, nil)
			if resp.StatusCode != http.StatusOK {
				t.Errorf("GET %s status = %d body=%q, want 200", p, resp.StatusCode, body)
			}
		}
	})
	t.Run("bank_id does not span segments", func(t *testing.T) {
		resp, body := h.call(t, http.MethodPost, "/v1/default/banks/a/b/memories/recall", bothTok, nil, nil)
		assert403(t, resp, body, obs.ReasonRouteNotAllowed)
	})
	t.Run("case-sensitive matching", func(t *testing.T) {
		resp, body := h.call(t, http.MethodPost, "/V1/Default/banks/user:u1/memories/recall", bothTok, nil, nil)
		assert403(t, resp, body, obs.ReasonRouteNotAllowed)
	})
	t.Run("query string does not affect matching", func(t *testing.T) {
		resp, body := h.call(t, http.MethodGet, graphPath+"?x=1&y=2", readTok, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d body=%q, want 200", resp.StatusCode, body)
		}
	})
}

// TC-SCOPE-13: 403 insufficient_scope response shape.
func TestTCScope13ForbiddenShape(t *testing.T) {
	h := newReadyHarness(t, nil)
	resp, body := h.call(t, http.MethodGet, graphPath, h.writeToken(), nil, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if body != `{"error":"insufficient_scope"}` {
		t.Errorf("body = %q, want {\"error\":\"insufficient_scope\"}", body)
	}
	assertHeaderValues(t, resp.Header, "WWW-Authenticate",
		[]string{`Bearer error="insufficient_scope", scope="memory:read"`})
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times, want 0", n)
	}
}

// TC-SCOPE-14: reflect is read-authorized, mental-model refresh is
// write-authorized.
func TestTCScope14ReflectAndRefresh(t *testing.T) {
	h := newReadyHarness(t, nil)
	readTok := h.readToken()
	writeTok := h.writeToken()
	refreshPath := "/v1/default/banks/user:u1/mental-models/mm-1/refresh"

	t.Run("read-only", func(t *testing.T) {
		resp, body := h.call(t, http.MethodPost, reflectPath, readTok, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("reflect with read token = %d %q, want 200", resp.StatusCode, body)
		}
		resp, body = h.call(t, http.MethodPost, refreshPath, readTok, nil, nil)
		assertInsufficientScope(t, resp, body, "memory:write")
	})
	t.Run("write-only", func(t *testing.T) {
		resp, body := h.call(t, http.MethodPost, reflectPath, writeTok, nil, nil)
		assertInsufficientScope(t, resp, body, "memory:read")
		resp, body = h.call(t, http.MethodPost, refreshPath, writeTok, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("refresh with write token = %d %q, want 200", resp.StatusCode, body)
		}
	})
}

// TC-SCOPE-15: authentication precedes authorization; no unauthenticated
// route-policy oracle.
func TestTCScope15AuthPrecedesAuthz(t *testing.T) {
	h := newReadyHarness(t, nil)
	for _, path := range []string{"/v1/other", "/mcp", graphPath} {
		t.Run(path, func(t *testing.T) {
			resp, body := h.callUnauth(t, http.MethodGet, path)
			assert401(t, resp, body, obs.ReasonMissingToken)
		})
	}
	if n := h.hindsight.RecordedCount(); n != 0 {
		t.Fatalf("upstream called %d times, want 0", n)
	}
}
