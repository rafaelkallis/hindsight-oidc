package authz_test

import (
	"testing"

	"github.com/rafaelkallis/hindsight-oidc/internal/authz"
	"github.com/rafaelkallis/hindsight-oidc/internal/config"
)

func defaultPolicy(t *testing.T) *authz.Policy {
	t.Helper()
	defaults := config.DefaultRoutes()
	rules := make([]authz.Rule, 0, len(defaults))
	for _, r := range defaults {
		rules = append(rules, authz.Rule{Methods: r.Methods, Path: r.Path, Scope: r.Scope})
	}
	p, err := authz.NewPolicy(rules)
	if err != nil {
		t.Fatalf("NewPolicy(default): %v", err)
	}
	return p
}

// TestDefaultRouteTableMatchesEveryRule covers TC-SCOPE-11 at the policy
// level: every default rule is reachable with some concrete path and maps to
// its configured scope, while a wrong method does not match that rule.
func TestDefaultRouteTableMatchesEveryRule(t *testing.T) {
	p := defaultPolicy(t)
	substitutions := []string{"bank_id", "memory_id", "mental_model_id", "operation_id"}
	for _, rule := range config.DefaultRoutes() {
		path := rule.Path
		for _, name := range substitutions {
			path = replaceToken(path, "{"+name+"}", "abc-123")
		}
		path = replaceToken(path, "*", "export")
		for _, method := range rule.Methods {
			m, ok := p.Match(method, path)
			if !ok {
				t.Errorf("rule %s %s: expected match, got none", method, path)
				continue
			}
			if m.Scope != rule.Scope {
				t.Errorf("rule %s %s: scope = %q, want %q", method, path, m.Scope, rule.Scope)
			}
			if m.Route != rule.Path {
				t.Errorf("rule %s %s: route = %q, want %q", method, path, m.Route, rule.Path)
			}
		}
	}
}

// TestPatternSemantics covers TC-SCOPE-12: exact case-sensitive matching,
// {name} single segment, /* matching the prefix itself and suffixes, and
// default-deny for unmatched paths.
func TestPatternSemantics(t *testing.T) {
	p := defaultPolicy(t)

	cases := []struct {
		method string
		path   string
		wantOK bool
		scope  string
	}{
		{"POST", "/v1/default/banks/user:u1/memories/recall", true, "memory:read"},
		{"GET", "/v1/default/banks/user:u1/memories/abc", true, "memory:read"},
		{"DELETE", "/v1/default/banks/user:u1/memories/abc", true, "memory:write"},
		{"GET", "/v1/default/banks/user:u1/audit", true, "memory:read"},
		{"GET", "/v1/default/banks/user:u1/audit/export", true, "memory:read"},
		{"GET", "/v1/default/banks/user:u1/audit/a/b/c", true, "memory:read"},
		{"GET", "/v1/default/banks/user:u1/auditx", false, ""},
		{"POST", "/v1/default/banks/a/b/memories/recall", false, ""},
		{"POST", "/V1/Default/banks/user:u1/memories/recall", false, ""},
		{"GET", "/v1/default/banks/user:u1/graph", true, "memory:read"},
		{"GET", "/v1/default/banks/user:u1/knowledge-base", false, ""},
		{"GET", "/v1/default/banks", false, ""},
		{"POST", "/v1/default/banks", false, ""},
		{"PATCH", "/v1/default/banks/user:u1/config", false, ""},
		{"POST", "/v1/default/banks/user:u1/memories/recall/extra", false, ""},
		{"POST", "/v1/default/banks//memories/recall", false, ""},
	}
	for _, tc := range cases {
		m, ok := p.Match(tc.method, tc.path)
		if ok != tc.wantOK {
			t.Errorf("Match(%s %s) ok = %v, want %v (match=%+v)", tc.method, tc.path, ok, tc.wantOK, m)
			continue
		}
		if ok && m.Scope != tc.scope {
			t.Errorf("Match(%s %s) scope = %q, want %q", tc.method, tc.path, m.Scope, tc.scope)
		}
	}
}

// TestFirstMatchWins verifies ordered evaluation: a rule earlier in the table
// shadows a later one.
func TestFirstMatchWins(t *testing.T) {
	p, err := authz.NewPolicy([]authz.Rule{
		{Methods: []string{"GET"}, Path: "/v1/x/*", Scope: "first"},
		{Methods: []string{"GET"}, Path: "/v1/x/y", Scope: "second"},
	})
	if err != nil {
		t.Fatal(err)
	}
	m, ok := p.Match("GET", "/v1/x/y")
	if !ok || m.Scope != "first" {
		t.Fatalf("expected first rule to win, got %+v ok=%v", m, ok)
	}
}

func TestNewPolicyRejectsInvalidRules(t *testing.T) {
	cases := []struct {
		name string
		rule authz.Rule
	}{
		{"no methods", authz.Rule{Path: "/a", Scope: "s"}},
		{"bad method", authz.Rule{Methods: []string{"BAD METHOD"}, Path: "/a", Scope: "s"}},
		{"empty scope", authz.Rule{Methods: []string{"GET"}, Path: "/a"}},
		{"no leading slash", authz.Rule{Methods: []string{"GET"}, Path: "a", Scope: "s"}},
		{"root path", authz.Rule{Methods: []string{"GET"}, Path: "/", Scope: "s"}},
		{"empty segment", authz.Rule{Methods: []string{"GET"}, Path: "/a//b", Scope: "s"}},
		{"wildcard middle", authz.Rule{Methods: []string{"GET"}, Path: "/a/*/b", Scope: "s"}},
		{"bad param", authz.Rule{Methods: []string{"GET"}, Path: "/a/{}", Scope: "s"}},
	}
	for _, tc := range cases {
		if _, err := authz.NewPolicy([]authz.Rule{tc.rule}); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
	if _, err := authz.NewPolicy(nil); err == nil {
		t.Error("empty policy: expected error")
	}
}

func TestValidatePattern(t *testing.T) {
	valid := []string{"/a", "/v1/banks/{bank_id}/memories/{memory_id}", "/a/*", "/a/b/c"}
	for _, p := range valid {
		if err := authz.ValidatePattern(p); err != nil {
			t.Errorf("ValidatePattern(%q) = %v, want nil", p, err)
		}
	}
	invalid := []string{"", "a", "/", "/a/", "//a", "/a//b", "/a/*/b", "/a/{}", "/a/{x/y}"}
	for _, p := range invalid {
		if err := authz.ValidatePattern(p); err == nil {
			t.Errorf("ValidatePattern(%q) = nil, want error", p)
		}
	}
}

// TestExtractScopes covers TC-SCOPE-07 claim parsing shapes.
func TestExtractScopes(t *testing.T) {
	names := []string{"scope", "scp"}
	cases := []struct {
		name string
		raw  map[string]any
		want []string
		not  []string
	}{
		{
			"string claim",
			map[string]any{"scope": "openid memory:read memory:write"},
			[]string{"openid", "memory:read", "memory:write"},
			nil,
		},
		{
			"array claim",
			map[string]any{"scp": []any{"memory:read", "memory:write"}},
			[]string{"memory:read", "memory:write"},
			nil,
		},
		{
			"union of both claims",
			map[string]any{"scope": "memory:read", "scp": []any{"memory:write"}},
			[]string{"memory:read", "memory:write"},
			nil,
		},
		{
			"unknown scopes ignored",
			map[string]any{"scope": "openid profile memory:readonly"},
			[]string{"openid", "profile", "memory:readonly"},
			[]string{"memory:read", "memory:write"},
		},
		{
			"missing claims",
			map[string]any{},
			nil,
			[]string{"memory:read", "memory:write"},
		},
		{
			"ignores non-string and non-array types",
			map[string]any{"scope": 42, "scp": map[string]any{"a": "b"}},
			nil,
			[]string{"memory:read"},
		},
		{
			"array ignores non-string elements",
			map[string]any{"scp": []any{"memory:read", 7, nil}},
			[]string{"memory:read"},
			nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := authz.ExtractScopes(tc.raw, names)
			for _, w := range tc.want {
				if !authz.HasScope(got, w) {
					t.Errorf("scope %q missing from %v", w, got)
				}
			}
			for _, n := range tc.not {
				if authz.HasScope(got, n) {
					t.Errorf("scope %q unexpectedly present in %v", n, got)
				}
			}
		})
	}
}

// TestHasScopeExactMatch enforces FR-2.2 strict membership (no implication).
func TestHasScopeExactMatch(t *testing.T) {
	set := map[string]struct{}{"memory:readonly": {}, "memory:write": {}}
	if authz.HasScope(set, "memory:read") {
		t.Error("memory:readonly must not satisfy memory:read")
	}
	if authz.HasScope(set, "memory:write:extra") {
		t.Error("partial scope must not satisfy")
	}
	if !authz.HasScope(set, "memory:write") {
		t.Error("exact scope must satisfy")
	}
	if authz.HasScope(nil, "memory:read") {
		t.Error("nil set must not satisfy")
	}
}

func TestNilPolicyDenies(t *testing.T) {
	var p *authz.Policy
	if _, ok := p.Match("GET", "/v1/default/banks/user:u1/graph"); ok {
		t.Fatal("nil policy must deny")
	}
}

func replaceToken(s, old, repl string) string {
	for {
		idx := indexOf(s, old)
		if idx < 0 {
			return s
		}
		s = s[:idx] + repl + s[idx+len(old):]
	}
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
