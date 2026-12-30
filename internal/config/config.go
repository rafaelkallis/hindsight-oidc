// Package config defines the configuration schema for hindsight-oidc,
// loads it from YAML with environment-variable overrides, applies defaults,
// validates it, and supports reload on SIGHUP.
//
// The schema mirrors section 5 of specification.md exactly. Every scalar,
// string-list and string->string-list map value may be overridden by an
// environment variable named HINDSIGHT_OIDC_<SECTION>_<FIELD> (uppercase,
// section and field names joined by underscores), e.g.
// HINDSIGHT_OIDC_HINDSIGHT_BASE_URL. Empty env vars are treated as unset.
// The structured list authorization.routes is YAML-only.
package config

import (
	"fmt"
	"time"
)

// Duration wraps time.Duration so it can be parsed from YAML strings such as
// "15m" or "300s".
type Duration struct {
	time.Duration
}

// UnmarshalYAML parses a duration string (or a bare number of nanoseconds).
func (d *Duration) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var v interface{}
	if err := unmarshal(&v); err != nil {
		return err
	}
	switch t := v.(type) {
	case string:
		parsed, err := time.ParseDuration(t)
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", t, err)
		}
		d.Duration = parsed
	case int:
		d.Duration = time.Duration(t)
	case float64:
		d.Duration = time.Duration(t)
	default:
		return fmt.Errorf("invalid duration value: %v", v)
	}
	return nil
}

// MarshalYAML renders the duration in its canonical string form.
func (d Duration) MarshalYAML() (interface{}, error) {
	return d.Duration.String(), nil
}

// Server holds listener and connection-level settings. Optional numeric and
// duration fields are pointers so an omitted value can be defaulted while an
// explicit zero/negative value is still rejected by Validate (TC-CONFIG-04).
type Server struct {
	ListenAddr            string    `yaml:"listen_addr"`
	ReadHeaderTimeout     *Duration `yaml:"read_header_timeout"`
	StreamResponseTimeout *Duration `yaml:"stream_response_timeout"`
	ShutdownTimeout       *Duration `yaml:"shutdown_timeout"`
	MaxHeaderBytes        *int      `yaml:"max_header_bytes"`
	MaxRequestBodyBytes   *int64    `yaml:"max_request_body_bytes"`
	AllowedMethods        []string  `yaml:"allowed_methods"`
}

// OIDC holds Pocket ID / OpenID Connect discovery and JWKS settings.
type OIDC struct {
	IssuerURL              string    `yaml:"issuer_url"`
	JWKSURL                string    `yaml:"jwks_url"`
	Audiences              []string  `yaml:"audiences"`
	JWKSRefreshInterval    *Duration `yaml:"jwks_refresh_interval"`
	JWKSMinRefreshCooldown *Duration `yaml:"jwks_min_refresh_cooldown"`
	ClockSkew              *Duration `yaml:"clock_skew"`
}

// Hindsight holds upstream proxy settings. APIKey is resolved from the
// environment variable named by APIKeyEnv (or the inline value); it is never
// rendered by String and must never be logged.
type Hindsight struct {
	BaseURL             string   `yaml:"base_url"`
	APIKeyEnv           string   `yaml:"api_key_env"`
	APIKey              string   `yaml:"-"`       // populated from env or inline value
	InlineAPIKey        string   `yaml:"api_key"` // dev-only inline alternative
	BlockedPathPrefixes []string `yaml:"blocked_path_prefixes"`
}

// Route is one ordered allow-list entry: the HTTP methods it covers, the
// path pattern, and the exact scope the token must carry.
type Route struct {
	Methods []string `yaml:"methods"`
	Path    string   `yaml:"path"`
	Scope   string   `yaml:"scope"`
}

// Authorization holds JWT claim extraction and route→scope policy settings.
type Authorization struct {
	SubjectClaim    string   `yaml:"subject_claim"`
	ScopeClaimNames []string `yaml:"scope_claim_names"`
	Routes          []Route  `yaml:"routes"`
}

// Headers holds ingress header stripping and upstream header injection names.
type Headers struct {
	UserIDHeader           string   `yaml:"user_id_header"`
	StripPrefixes          []string `yaml:"strip_prefixes"`
	TraceIDHeader          string   `yaml:"trace_id_header"`
	TraceIDIncomingHeaders []string `yaml:"trace_id_incoming_headers"`
}

// Observability holds logging, metrics, and health endpoint settings.
type Observability struct {
	LogLevel    string `yaml:"log_level"`
	MetricsPath string `yaml:"metrics_path"`
	HealthzPath string `yaml:"healthz_path"`
	ReadyzPath  string `yaml:"readyz_path"`
}

// Config is the top-level configuration document.
type Config struct {
	Server        Server        `yaml:"server"`
	OIDC          OIDC          `yaml:"oidc"`
	Hindsight     Hindsight     `yaml:"hindsight"`
	Authorization Authorization `yaml:"authorization"`
	Headers       Headers       `yaml:"headers"`
	Observability Observability `yaml:"observability"`
}

// DefaultRoutes returns the built-in ordered route→scope table from
// specification.md FR-2.4 (also the default value of authorization.routes).
// A fresh slice is returned on each call.
func DefaultRoutes() []Route {
	return []Route{
		// --- memory:read ---
		{Methods: []string{"POST"}, Path: "/v1/default/banks/{bank_id}/memories/recall", Scope: "memory:read"},
		{Methods: []string{"POST"}, Path: "/v1/default/banks/{bank_id}/reflect", Scope: "memory:read"},
		{Methods: []string{"GET"}, Path: "/v1/default/banks/{bank_id}/graph", Scope: "memory:read"},
		{Methods: []string{"GET"}, Path: "/v1/default/banks/{bank_id}/profile", Scope: "memory:read"},
		{Methods: []string{"GET"}, Path: "/v1/default/banks/{bank_id}/memories/{memory_id}", Scope: "memory:read"},
		{Methods: []string{"GET"}, Path: "/v1/default/banks/{bank_id}/audit/*", Scope: "memory:read"},
		{Methods: []string{"GET"}, Path: "/v1/default/banks/{bank_id}/export", Scope: "memory:read"},
		{Methods: []string{"GET"}, Path: "/v1/default/banks/{bank_id}/mental-models", Scope: "memory:read"},
		{Methods: []string{"GET"}, Path: "/v1/default/banks/{bank_id}/mental-models/{mental_model_id}", Scope: "memory:read"},
		{Methods: []string{"GET"}, Path: "/v1/default/banks/{bank_id}/operations/{operation_id}", Scope: "memory:read"},
		// --- memory:write ---
		{Methods: []string{"POST"}, Path: "/v1/default/banks/{bank_id}/memories", Scope: "memory:write"},
		{Methods: []string{"DELETE"}, Path: "/v1/default/banks/{bank_id}/memories", Scope: "memory:write"},
		{Methods: []string{"DELETE"}, Path: "/v1/default/banks/{bank_id}/memories/{memory_id}", Scope: "memory:write"},
		{Methods: []string{"POST"}, Path: "/v1/default/banks/{bank_id}/memories/clear", Scope: "memory:write"},
		{Methods: []string{"POST"}, Path: "/v1/default/banks/{bank_id}/mental-models", Scope: "memory:write"},
		{Methods: []string{"PATCH"}, Path: "/v1/default/banks/{bank_id}/mental-models/{mental_model_id}", Scope: "memory:write"},
		{Methods: []string{"DELETE"}, Path: "/v1/default/banks/{bank_id}/mental-models/{mental_model_id}", Scope: "memory:write"},
		{Methods: []string{"POST"}, Path: "/v1/default/banks/{bank_id}/mental-models/{mental_model_id}/refresh", Scope: "memory:write"},
	}
}
