package config

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/rafaelkallis/hindsight-oidc/internal/authz"
)

// EnvPrefix is the prefix for environment-variable overrides. Any config value
// may be overridden by HINDSIGHT_OIDC_<SECTION>_<FIELD> (uppercase, sections
// and field names joined by underscores), e.g.
// HINDSIGHT_OIDC_HINDSIGHT_BASE_URL.
const EnvPrefix = "HINDSIGHT_OIDC_"

// DefaultAPIKeyEnv is the environment variable read for the Hindsight API key
// when hindsight.api_key_env is not set.
const DefaultAPIKeyEnv = "HINDSIGHT_API_KEY" //nolint:gosec // env var name, not a credential

// Load reads the YAML config file at path, applies environment-variable
// overrides, fills defaults for omitted values, resolves the Hindsight API
// key from the environment, and validates the result.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	cfg := &Config{}
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true) // reject unknown keys so typos fail fast
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("parse config file %s: %w", path, err)
	}

	// ApplyDefaults fills omitted (nil/empty) values with the section 5
	// defaults. A string field whose default is non-empty therefore cannot
	// distinguish "omitted" from "explicitly set to empty"; reject the
	// explicit-empty spelling of authorization.subject_claim up front
	// (TC-CONFIG-04) while keeping omitted-field defaulting intact.
	if err := rejectExplicitEmpty(raw); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}

	cfg.ApplyDefaults()

	if err := applyEnvOverrides(cfg); err != nil {
		return nil, err
	}

	if err := cfg.resolveAPIKey(); err != nil {
		return nil, err
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}
	return cfg, nil
}

// rejectExplicitEmpty catches string fields that must not be explicitly empty
// even though an omitted value is defaulted. Today that is
// authorization.subject_claim: omission yields the default "sub", while an
// explicit `subject_claim: ""` is a configuration error (TC-CONFIG-04).
func rejectExplicitEmpty(raw []byte) error {
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		// The strict decoder has already parsed this document; a second
		// decode failure is unexpected and surfaced as an error.
		return fmt.Errorf("parse config for validation: %w", err)
	}
	authz, ok := doc["authorization"].(map[string]any)
	if !ok {
		return nil
	}
	if v, present := authz["subject_claim"]; present {
		if s, isStr := v.(string); isStr && s == "" {
			return fmt.Errorf("invalid configuration: authorization.subject_claim must not be empty")
		}
	}
	return nil
}

// ApplyDefaults fills in the specification section 5 defaults for any value
// omitted from the config file. Explicit zero/negative values are preserved so
// Validate can reject them (TC-CONFIG-04).
func (c *Config) ApplyDefaults() {
	if c.Server.ListenAddr == "" {
		c.Server.ListenAddr = ":8080"
	}
	if c.Server.ReadHeaderTimeout == nil {
		c.Server.ReadHeaderTimeout = &Duration{Duration: 5 * time.Second}
	}
	if c.Server.StreamResponseTimeout == nil {
		c.Server.StreamResponseTimeout = &Duration{Duration: 300 * time.Second}
	}
	if c.Server.ShutdownTimeout == nil {
		c.Server.ShutdownTimeout = &Duration{Duration: 30 * time.Second}
	}
	if c.Server.MaxHeaderBytes == nil {
		v := 32768
		c.Server.MaxHeaderBytes = &v
	}
	if c.Server.MaxRequestBodyBytes == nil {
		v := int64(10485760)
		c.Server.MaxRequestBodyBytes = &v
	}
	if c.Server.AllowedMethods == nil {
		c.Server.AllowedMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
	}

	if c.OIDC.JWKSRefreshInterval == nil {
		c.OIDC.JWKSRefreshInterval = &Duration{Duration: 15 * time.Minute}
	}
	if c.OIDC.JWKSMinRefreshCooldown == nil {
		c.OIDC.JWKSMinRefreshCooldown = &Duration{Duration: 10 * time.Second}
	}
	if c.OIDC.ClockSkew == nil {
		c.OIDC.ClockSkew = &Duration{Duration: 30 * time.Second}
	}

	if c.Hindsight.APIKeyEnv == "" {
		c.Hindsight.APIKeyEnv = DefaultAPIKeyEnv
	}
	if c.Hindsight.BlockedPathPrefixes == nil {
		c.Hindsight.BlockedPathPrefixes = []string{"/mcp", "/ui", "/docs", "/redoc", "/openapi.json"}
	}

	if c.Authorization.SubjectClaim == "" {
		c.Authorization.SubjectClaim = "sub"
	}
	if c.Authorization.ScopeClaimNames == nil {
		c.Authorization.ScopeClaimNames = []string{"scope", "scp"}
	}
	if c.Authorization.Routes == nil {
		c.Authorization.Routes = DefaultRoutes()
	}

	if c.Headers.UserIDHeader == "" {
		c.Headers.UserIDHeader = "x-user-id"
	}
	if c.Headers.StripPrefixes == nil {
		c.Headers.StripPrefixes = []string{"x-hindsight-"}
	}
	if c.Headers.TraceIDHeader == "" {
		c.Headers.TraceIDHeader = "x-trace-id"
	}
	if c.Headers.TraceIDIncomingHeaders == nil {
		c.Headers.TraceIDIncomingHeaders = []string{"x-trace-id", "x-request-id", "traceparent"}
	}

	if c.Observability.LogLevel == "" {
		c.Observability.LogLevel = "info"
	}
	if c.Observability.MetricsPath == "" {
		c.Observability.MetricsPath = "/metrics"
	}
	if c.Observability.HealthzPath == "" {
		c.Observability.HealthzPath = "/healthz"
	}
	if c.Observability.ReadyzPath == "" {
		c.Observability.ReadyzPath = "/readyz"
	}
}

// resolveAPIKey populates Hindsight.APIKey from the environment variable named
// by APIKeyEnv, falling back to an inline value in the config file. Error
// messages are generic and never include secret values.
func (c *Config) resolveAPIKey() error {
	envName := strings.TrimSpace(c.Hindsight.APIKeyEnv)
	if envName == "" {
		envName = DefaultAPIKeyEnv
	}
	if v := os.Getenv(envName); v != "" {
		c.Hindsight.APIKey = v
		return nil
	}
	if c.Hindsight.InlineAPIKey != "" {
		c.Hindsight.APIKey = c.Hindsight.InlineAPIKey
		return nil
	}
	return fmt.Errorf("hindsight API key is not configured: set the %s environment variable (or the variable named by hindsight.api_key_env), or provide hindsight.api_key in the config file", envName)
}

// applyEnvOverrides walks every scalar/slice/map field of the config and
// overrides it from the corresponding environment variable when that variable
// is set to a non-empty value. Nested blocks (e.g. headers) are visited too,
// producing names like HINDSIGHT_OIDC_HEADERS_STRIP_PREFIXES. The structured
// list authorization.routes is YAML-only and skipped.
func applyEnvOverrides(cfg *Config) error {
	return applyEnvOverridesStruct(reflect.ValueOf(cfg).Elem(), "")
}

// applyEnvOverridesStruct walks the fields of v, recursing into nested structs
// (except Duration, which is scalar-like). prefix is the underscore-joined yaml
// path of the fields above v; it is empty at the top level.
func applyEnvOverridesStruct(v reflect.Value, prefix string) error {
	t := v.Type()
	for i := 0; i < v.NumField(); i++ {
		field := t.Field(i)
		key := yamlKey(field)
		if key == "" {
			continue // e.g. APIKey (yaml:"-")
		}
		path := key
		if prefix != "" {
			path = prefix + "_" + key
		}
		fv := v.Field(i)
		if fv.Kind() == reflect.Struct {
			if _, isDuration := fv.Interface().(Duration); !isDuration {
				if err := applyEnvOverridesStruct(fv, path); err != nil {
					return err
				}
				continue
			}
		}
		// Structured lists (e.g. authorization.routes) are YAML-only.
		if fv.Kind() == reflect.Slice && fv.Type().Elem().Kind() != reflect.String {
			continue
		}
		envName := EnvPrefix + strings.ToUpper(path)
		raw, ok := os.LookupEnv(envName)
		if !ok || raw == "" {
			continue
		}
		if err := setFromEnv(fv, raw); err != nil {
			return fmt.Errorf("env override %s: %w", envName, err)
		}
	}
	return nil
}

// yamlKey returns the yaml tag name of a struct field, or "" if the field is
// skipped (tag "-") or has no tag.
func yamlKey(field reflect.StructField) string {
	tag := field.Tag.Get("yaml")
	if tag == "-" || tag == "" {
		return ""
	}
	if idx := strings.Index(tag, ","); idx >= 0 {
		tag = tag[:idx]
	}
	return tag
}

// setFromEnv converts raw env text to the field's type. Lists accept
// comma-separated values; maps accept comma-separated key=value pairs.
func setFromEnv(field reflect.Value, raw string) error {
	if field.Kind() == reflect.Pointer {
		elem := reflect.New(field.Type().Elem())
		if err := setFromEnv(elem.Elem(), raw); err != nil {
			return err
		}
		field.Set(elem)
		return nil
	}
	// Duration is a struct wrapping time.Duration; handle it first.
	if _, ok := field.Interface().(Duration); ok {
		v, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("expected duration (e.g. \"15m\"), got %q", raw)
		}
		field.Set(reflect.ValueOf(Duration{Duration: v}))
		return nil
	}
	switch field.Kind() {
	case reflect.String:
		field.SetString(raw)
	case reflect.Bool:
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("expected boolean, got %q", raw)
		}
		field.SetBool(v)
	case reflect.Int:
		v, err := strconv.Atoi(raw)
		if err != nil {
			return fmt.Errorf("expected integer, got %q", raw)
		}
		field.SetInt(int64(v))
	case reflect.Int64:
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return fmt.Errorf("expected integer, got %q", raw)
		}
		field.SetInt(v)
	case reflect.Slice:
		if field.Type().Elem().Kind() != reflect.String {
			return fmt.Errorf("unsupported list type %s", field.Type())
		}
		parts := strings.Split(raw, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		field.Set(reflect.ValueOf(out))
	case reflect.Map:
		if field.Type().Key().Kind() != reflect.String || field.Type().Elem().Kind() != reflect.Slice {
			return fmt.Errorf("unsupported map type %s", field.Type())
		}
		out := map[string][]string{}
		for _, pair := range strings.Split(raw, ",") {
			k, v, found := strings.Cut(strings.TrimSpace(pair), "=")
			if !found || k == "" {
				return fmt.Errorf("expected key=value pairs, got %q", raw)
			}
			out[k] = strings.Split(v, ":")
		}
		field.Set(reflect.ValueOf(out))
	default:
		return fmt.Errorf("unsupported field type %s", field.Kind())
	}
	return nil
}

// Validate checks cross-field consistency and required values, returning
// clear errors. It must not print secret values.
func (c *Config) Validate() error {
	var errs []string
	addf := func(format string, args ...interface{}) {
		errs = append(errs, fmt.Sprintf(format, args...))
	}

	// server
	if c.Server.ListenAddr == "" {
		addf("server.listen_addr must not be empty")
	}
	if c.Server.ReadHeaderTimeout != nil && c.Server.ReadHeaderTimeout.Duration <= 0 {
		addf("server.read_header_timeout must be positive")
	}
	if c.Server.StreamResponseTimeout != nil && c.Server.StreamResponseTimeout.Duration <= 0 {
		addf("server.stream_response_timeout must be positive")
	}
	if c.Server.ShutdownTimeout != nil && c.Server.ShutdownTimeout.Duration <= 0 {
		addf("server.shutdown_timeout must be positive")
	}
	if c.Server.MaxHeaderBytes != nil && *c.Server.MaxHeaderBytes <= 0 {
		addf("server.max_header_bytes must be positive")
	}
	if c.Server.MaxRequestBodyBytes != nil && *c.Server.MaxRequestBodyBytes < 0 {
		addf("server.max_request_body_bytes must be non-negative")
	}
	if len(c.Server.AllowedMethods) == 0 {
		addf("server.allowed_methods must contain at least one method")
	}
	for _, m := range c.Server.AllowedMethods {
		if !authz.ValidMethod(m) {
			addf("server.allowed_methods entry %q is not a valid HTTP method", m)
		}
	}

	// oidc
	if c.OIDC.IssuerURL == "" {
		addf("oidc.issuer_url must not be empty")
	} else if !validHTTPURL(c.OIDC.IssuerURL) {
		addf("oidc.issuer_url %q must be a valid http(s) URL", c.OIDC.IssuerURL)
	}
	if c.OIDC.JWKSURL != "" && !validHTTPURL(c.OIDC.JWKSURL) {
		addf("oidc.jwks_url %q must be a valid http(s) URL", c.OIDC.JWKSURL)
	}
	if len(c.OIDC.Audiences) == 0 {
		addf("oidc.audiences must contain at least one audience")
	}
	for _, a := range c.OIDC.Audiences {
		if a == "" {
			addf("oidc.audiences entries must not be empty")
		}
	}
	if c.OIDC.JWKSRefreshInterval != nil && c.OIDC.JWKSRefreshInterval.Duration <= 0 {
		addf("oidc.jwks_refresh_interval must be positive")
	}
	if c.OIDC.JWKSMinRefreshCooldown != nil && c.OIDC.JWKSMinRefreshCooldown.Duration < 0 {
		addf("oidc.jwks_min_refresh_cooldown must be non-negative")
	}
	if c.OIDC.ClockSkew != nil && c.OIDC.ClockSkew.Duration < 0 {
		addf("oidc.clock_skew must be non-negative")
	}

	// hindsight
	if c.Hindsight.BaseURL == "" {
		addf("hindsight.base_url must not be empty")
	} else if !validHTTPURL(c.Hindsight.BaseURL) {
		addf("hindsight.base_url %q must be a valid http(s) URL", c.Hindsight.BaseURL)
	}
	for _, p := range c.Hindsight.BlockedPathPrefixes {
		if !strings.HasPrefix(p, "/") {
			addf("hindsight.blocked_path_prefixes entry %q must start with \"/\"", p)
		}
	}

	// authorization
	if c.Authorization.SubjectClaim == "" {
		addf("authorization.subject_claim must not be empty")
	}
	if len(c.Authorization.ScopeClaimNames) == 0 {
		addf("authorization.scope_claim_names must contain at least one claim name")
	}
	for _, n := range c.Authorization.ScopeClaimNames {
		if n == "" {
			addf("authorization.scope_claim_names entries must not be empty")
		}
	}
	if len(c.Authorization.Routes) == 0 {
		addf("authorization.routes must contain at least one route")
	}
	for i, r := range c.Authorization.Routes {
		if len(r.Methods) == 0 {
			addf("authorization.routes[%d].methods must not be empty", i)
		}
		for _, m := range r.Methods {
			if !authz.ValidMethod(m) {
				addf("authorization.routes[%d].methods entry %q is not a valid HTTP method", i, m)
			}
		}
		if r.Path == "" {
			addf("authorization.routes[%d].path must not be empty", i)
		} else if !strings.HasPrefix(r.Path, "/") {
			addf("authorization.routes[%d].path %q must start with \"/\"", i, r.Path)
		} else if err := authz.ValidatePattern(r.Path); err != nil {
			addf("authorization.routes[%d].path %q is invalid: %v", i, r.Path, err)
		}
		if r.Scope == "" {
			addf("authorization.routes[%d].scope must not be empty", i)
		}
	}

	// headers
	if c.Headers.UserIDHeader == "" {
		addf("headers.user_id_header must not be empty")
	}
	if c.Headers.TraceIDHeader == "" {
		addf("headers.trace_id_header must not be empty")
	}
	for _, p := range c.Headers.StripPrefixes {
		if p == "" {
			addf("headers.strip_prefixes entries must not be empty")
		}
	}
	for _, h := range c.Headers.TraceIDIncomingHeaders {
		if h == "" {
			addf("headers.trace_id_incoming_headers entries must not be empty")
		}
	}

	// observability
	switch c.Observability.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		addf("observability.log_level must be one of \"debug\", \"info\", \"warn\", \"error\", got %q", c.Observability.LogLevel)
	}
	paths := map[string]string{
		"metrics_path": c.Observability.MetricsPath,
		"healthz_path": c.Observability.HealthzPath,
		"readyz_path":  c.Observability.ReadyzPath,
	}
	for name, p := range paths {
		if !strings.HasPrefix(p, "/") {
			addf("observability.%s %q must start with \"/\"", name, p)
		}
	}
	if c.Observability.MetricsPath == c.Observability.HealthzPath ||
		c.Observability.MetricsPath == c.Observability.ReadyzPath ||
		c.Observability.HealthzPath == c.Observability.ReadyzPath {
		addf("observability.metrics_path, healthz_path and readyz_path must be distinct")
	}

	if len(errs) > 0 {
		return fmt.Errorf("invalid configuration: %s", strings.Join(errs, "; "))
	}
	return nil
}

func validHTTPURL(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return false
	}
	return parsed.Host != ""
}

// ReloadOnSIGHUP blocks until ctx is cancelled, reloading the configuration
// from path on every SIGHUP. On each successful reload it invokes onChange
// with the new *Config; on failure it invokes onError (if non-nil) with the
// error and keeps the previously loaded configuration in effect. Returns the
// process-exit signal if SIGINT/SIGTERM is received, or ctx.Err() on
// cancellation.
func ReloadOnSIGHUP(ctx context.Context, path string, onChange func(*Config), onError func(error)) error {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigs)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case sig := <-sigs:
			if sig != syscall.SIGHUP {
				return nil
			}
			cfg, err := Load(path)
			if err != nil {
				if onError != nil {
					onError(fmt.Errorf("reload config after SIGHUP: %w", err))
				}
				continue
			}
			onChange(cfg)
		}
	}
}
