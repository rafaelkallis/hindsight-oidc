// Package authz implements the ordered, default-deny route→scope policy and
// OIDC scope-claim extraction for hindsight-oidc (specification FR-2).
//
// Pattern semantics (FR-2.4): matching is exact and case-sensitive on the
// decoded request path (the query string is never part of matching). Literal
// segments match themselves; "{name}" matches exactly one non-empty segment;
// a trailing "/*" matches the prefix path itself and any suffix. Rules are
// evaluated in order and the first match wins; no match is a denial.
package authz

import (
	"fmt"
	"strings"
)

// Rule is one allow-list entry: the HTTP methods it applies to, its path
// pattern, and the exact scope the token must carry.
type Rule struct {
	Methods []string
	Path    string
	Scope   string
}

// Policy is a compiled, read-only ordered rule table. It is safe for
// concurrent use.
type Policy struct {
	rules []compiledRule
}

type compiledRule struct {
	methods map[string]bool
	pattern pathPattern
	scope   string
	path    string
}

// NewPolicy validates and compiles rules in order.
func NewPolicy(rules []Rule) (*Policy, error) {
	if len(rules) == 0 {
		return nil, fmt.Errorf("authz: at least one route rule is required")
	}
	out := make([]compiledRule, 0, len(rules))
	for i, r := range rules {
		if len(r.Methods) == 0 {
			return nil, fmt.Errorf("authz: route %d: methods must not be empty", i)
		}
		methods := make(map[string]bool, len(r.Methods))
		for _, m := range r.Methods {
			if !ValidMethod(m) {
				return nil, fmt.Errorf("authz: route %d: invalid HTTP method %q", i, m)
			}
			methods[m] = true
		}
		if r.Scope == "" {
			return nil, fmt.Errorf("authz: route %d: scope must not be empty", i)
		}
		pat, err := compilePattern(r.Path)
		if err != nil {
			return nil, fmt.Errorf("authz: route %d: %w", i, err)
		}
		out = append(out, compiledRule{methods: methods, pattern: pat, scope: r.Scope, path: r.Path})
	}
	return &Policy{rules: out}, nil
}

// ValidatePattern reports whether path is a valid route pattern (starts with
// "/", no empty segments, only well-formed "{name}" parameters, and "*" only
// as the final segment).
func ValidatePattern(path string) error {
	_, err := compilePattern(path)
	return err
}

// ValidMethod reports whether m is a non-empty RFC 7230 token (the valid
// shape of an HTTP method).
func ValidMethod(m string) bool {
	if m == "" {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		if !isTokenChar(c) {
			return false
		}
	}
	return true
}

func isTokenChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

type segment struct {
	literal string
	param   bool
}

func (s segment) match(seg string) bool {
	if s.param {
		return seg != ""
	}
	return seg == s.literal
}

type pathPattern struct {
	segments []segment
	wildcard bool // trailing "/*": prefix segments match the path or any suffix
	raw      string
}

func compilePattern(path string) (pathPattern, error) {
	if !strings.HasPrefix(path, "/") {
		return pathPattern{}, fmt.Errorf("path %q must start with \"/\"", path)
	}
	if path == "/" {
		return pathPattern{}, fmt.Errorf("path %q must contain at least one segment", path)
	}
	rawSegs := strings.Split(strings.TrimPrefix(path, "/"), "/")
	wildcard := false
	if len(rawSegs) > 0 && rawSegs[len(rawSegs)-1] == "*" {
		wildcard = true
		rawSegs = rawSegs[:len(rawSegs)-1]
	}
	if len(rawSegs) == 0 {
		return pathPattern{}, fmt.Errorf("path %q: wildcard requires a prefix segment", path)
	}
	segs := make([]segment, 0, len(rawSegs))
	for _, s := range rawSegs {
		switch {
		case s == "":
			return pathPattern{}, fmt.Errorf("path %q contains an empty segment", path)
		case s == "*":
			return pathPattern{}, fmt.Errorf("path %q: wildcard is only allowed as the final segment", path)
		case strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") && len(s) > 2:
			name := s[1 : len(s)-1]
			if strings.ContainsAny(name, "{}/*") {
				return pathPattern{}, fmt.Errorf("path %q: invalid parameter segment %q", path, s)
			}
			segs = append(segs, segment{param: true})
		case strings.ContainsAny(s, "{}"):
			return pathPattern{}, fmt.Errorf("path %q: malformed parameter segment %q", path, s)
		default:
			segs = append(segs, segment{literal: s})
		}
	}
	return pathPattern{segments: segs, wildcard: wildcard, raw: path}, nil
}

func splitPath(path string) []string {
	return strings.Split(strings.TrimPrefix(path, "/"), "/")
}

func (p pathPattern) match(path string) bool {
	segs := splitPath(path)
	if p.wildcard {
		if len(segs) < len(p.segments) {
			return false
		}
		for i, ps := range p.segments {
			if !ps.match(segs[i]) {
				return false
			}
		}
		return true
	}
	if len(segs) != len(p.segments) {
		return false
	}
	for i, ps := range p.segments {
		if !ps.match(segs[i]) {
			return false
		}
	}
	return true
}

// Match returns the first rule matching method and path. The bool reports
// whether any rule matched; callers deny unmatched requests (default-deny).
func (p *Policy) Match(method, path string) (RuleMatch, bool) {
	if p == nil {
		return RuleMatch{}, false
	}
	for _, r := range p.rules {
		if !r.methods[method] {
			continue
		}
		if r.pattern.match(path) {
			return RuleMatch{Route: r.path, Scope: r.scope}, true
		}
	}
	return RuleMatch{}, false
}

// RuleMatch is the matched route's pattern (used as the path_template /
// route label) and required scope.
type RuleMatch struct {
	Route string
	Scope string
}

// ExtractScopes reads the claims named by claimNames in order and unions the
// granted scopes. A claim value may be a whitespace-delimited string or an
// array of strings; other types are ignored (FR-2.1). Missing claims yield an
// empty set (fail-closed per FR-2.3).
func ExtractScopes(raw map[string]any, claimNames []string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, name := range claimNames {
		v, ok := raw[name]
		if !ok {
			continue
		}
		switch t := v.(type) {
		case string:
			addScopeFields(out, t)
		case []any:
			for _, elem := range t {
				if s, ok := elem.(string); ok {
					addScopeFields(out, s)
				}
			}
		}
	}
	return out
}

func addScopeFields(out map[string]struct{}, s string) {
	for _, f := range strings.Fields(s) {
		out[f] = struct{}{}
	}
}

// HasScope reports whether scopeSet contains required exactly (strict matching,
// no implication; FR-2.2).
func HasScope(scopeSet map[string]struct{}, required string) bool {
	_, ok := scopeSet[required]
	return ok
}
