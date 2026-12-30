package config_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/rafaelkallis/hindsight-oidc/internal/config"
)

// isolateEnv removes any HINDSIGHT_OIDC_* / HINDSIGHT_API_KEY variables from
// the test process environment for the duration of the test, restoring them
// on cleanup so tests never depend on the host environment.
func isolateEnv(t *testing.T) {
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

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// minimalConfig is a valid config relying on defaults plus an inline key.
const minimalConfig = `
server:
  listen_addr: "127.0.0.1:8080"
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
  api_key: "inline-test-key"
`

func TestDurationYAML(t *testing.T) {
	type doc struct {
		D config.Duration `yaml:"d"`
	}
	var out doc
	if err := yaml.Unmarshal([]byte(`d: "15m"`), &out); err != nil {
		t.Fatalf("unmarshal duration: %v", err)
	}
	if out.D.Duration != 15*time.Minute {
		t.Fatalf("duration = %v, want 15m", out.D.Duration)
	}
	b, err := yaml.Marshal(out)
	if err != nil {
		t.Fatalf("marshal duration: %v", err)
	}
	if !strings.Contains(string(b), "15m0s") && !strings.Contains(string(b), "15m") {
		t.Fatalf("marshaled duration = %q", string(b))
	}
	if err := yaml.Unmarshal([]byte(`d: "notaduration"`), &out); err == nil {
		t.Fatal("invalid duration must fail to unmarshal")
	}
}

// TestLoadExampleConfigMatchesSpecSchema covers TC-CONFIG-10: the repo
// config.example.yaml parses and validates, matches the specification section
// 5 schema block structurally 1:1, and its values equal the documented
// defaults.
func TestLoadExampleConfigMatchesSpecSchema(t *testing.T) {
	isolateEnv(t)
	t.Setenv(config.DefaultAPIKeyEnv, "example-test-key")

	examplePath := filepath.Join("..", "..", "config.example.yaml")
	cfg, err := config.Load(examplePath)
	if err != nil {
		t.Fatalf("Load(config.example.yaml): %v", err)
	}
	if cfg.Hindsight.APIKey != "example-test-key" {
		t.Fatalf("APIKey not resolved from env")
	}

	exampleRaw, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatal(err)
	}
	specRaw, err := os.ReadFile(filepath.Join("..", "..", "specification.md"))
	if err != nil {
		t.Fatal(err)
	}
	specBlock := extractSpecSchemaBlock(t, string(specRaw))

	var exampleDoc, specDoc any
	if err := yaml.Unmarshal(exampleRaw, &exampleDoc); err != nil {
		t.Fatalf("parse config.example.yaml: %v", err)
	}
	if err := yaml.Unmarshal([]byte(specBlock), &specDoc); err != nil {
		t.Fatalf("parse specification schema block: %v", err)
	}
	if !reflect.DeepEqual(exampleDoc, specDoc) {
		t.Fatalf("config.example.yaml diverges from specification.md section 5 schema")
	}

	// Spot-check the documented defaults/default route table.
	if cfg.Server.ListenAddr != ":8080" {
		t.Errorf("listen_addr = %q", cfg.Server.ListenAddr)
	}
	if cfg.Server.ReadHeaderTimeout.Duration != 5*time.Second {
		t.Errorf("read_header_timeout = %v", cfg.Server.ReadHeaderTimeout.Duration)
	}
	if cfg.Server.StreamResponseTimeout.Duration != 300*time.Second {
		t.Errorf("stream_response_timeout = %v", cfg.Server.StreamResponseTimeout.Duration)
	}
	if cfg.Server.ShutdownTimeout.Duration != 30*time.Second {
		t.Errorf("shutdown_timeout = %v", cfg.Server.ShutdownTimeout.Duration)
	}
	if *cfg.Server.MaxHeaderBytes != 32768 {
		t.Errorf("max_header_bytes = %d", *cfg.Server.MaxHeaderBytes)
	}
	if *cfg.Server.MaxRequestBodyBytes != 10485760 {
		t.Errorf("max_request_body_bytes = %d", *cfg.Server.MaxRequestBodyBytes)
	}
	if !reflect.DeepEqual(cfg.Server.AllowedMethods, []string{"GET", "POST", "PUT", "PATCH", "DELETE"}) {
		t.Errorf("allowed_methods = %v", cfg.Server.AllowedMethods)
	}
	if cfg.OIDC.JWKSRefreshInterval.Duration != 15*time.Minute {
		t.Errorf("jwks_refresh_interval = %v", cfg.OIDC.JWKSRefreshInterval.Duration)
	}
	if cfg.OIDC.JWKSMinRefreshCooldown.Duration != 10*time.Second {
		t.Errorf("jwks_min_refresh_cooldown = %v", cfg.OIDC.JWKSMinRefreshCooldown.Duration)
	}
	if cfg.OIDC.ClockSkew.Duration != 30*time.Second {
		t.Errorf("clock_skew = %v", cfg.OIDC.ClockSkew.Duration)
	}
	if !reflect.DeepEqual(cfg.Authorization.Routes, config.DefaultRoutes()) {
		t.Errorf("routes differ from config.DefaultRoutes()")
	}
	if !reflect.DeepEqual(cfg.Headers.StripPrefixes, []string{"x-hindsight-"}) {
		t.Errorf("strip_prefixes = %v", cfg.Headers.StripPrefixes)
	}
	if !reflect.DeepEqual(cfg.Hindsight.BlockedPathPrefixes, []string{"/mcp", "/ui", "/docs", "/redoc", "/openapi.json"}) {
		t.Errorf("blocked_path_prefixes = %v", cfg.Hindsight.BlockedPathPrefixes)
	}
	if cfg.Authorization.SubjectClaim != "sub" ||
		!reflect.DeepEqual(cfg.Authorization.ScopeClaimNames, []string{"scope", "scp"}) {
		t.Errorf("authorization defaults wrong: %+v", cfg.Authorization)
	}
	if cfg.Headers.UserIDHeader != "x-user-id" || cfg.Headers.TraceIDHeader != "x-trace-id" ||
		!reflect.DeepEqual(cfg.Headers.TraceIDIncomingHeaders, []string{"x-trace-id", "x-request-id", "traceparent"}) {
		t.Errorf("headers defaults wrong: %+v", cfg.Headers)
	}
	if cfg.Observability.LogLevel != "info" || cfg.Observability.MetricsPath != "/metrics" ||
		cfg.Observability.HealthzPath != "/healthz" || cfg.Observability.ReadyzPath != "/readyz" {
		t.Errorf("observability defaults wrong: %+v", cfg.Observability)
	}
}

// extractSpecSchemaBlock returns the first ```yaml fenced block after the
// "## 5. Configuration Schema" heading in specification.md.
func extractSpecSchemaBlock(t *testing.T, spec string) string {
	t.Helper()
	heading := "## 5. Configuration Schema"
	start := strings.Index(spec, heading)
	if start < 0 {
		t.Fatal("specification.md: section 5 heading not found")
	}
	rest := spec[start:]
	fence := strings.Index(rest, "```yaml\n")
	if fence < 0 {
		t.Fatal("specification.md: no yaml block in section 5")
	}
	rest = rest[fence+len("```yaml\n"):]
	end := strings.Index(rest, "\n```")
	if end < 0 {
		t.Fatal("specification.md: unterminated yaml block in section 5")
	}
	return rest[:end]
}

// TestDefaultsAppliedWhenOmitted verifies omitted fields get the section 5
// defaults (including the default route table and inline key fallback).
func TestDefaultsAppliedWhenOmitted(t *testing.T) {
	isolateEnv(t)
	cfg, err := config.Load(writeConfig(t, `
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
  api_key: "inline-key"
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.ListenAddr != ":8080" {
		t.Errorf("listen_addr default = %q", cfg.Server.ListenAddr)
	}
	if *cfg.Server.MaxRequestBodyBytes != 10485760 {
		t.Errorf("max_request_body_bytes default = %d", *cfg.Server.MaxRequestBodyBytes)
	}
	if cfg.OIDC.JWKSRefreshInterval.Duration != 15*time.Minute {
		t.Errorf("jwks_refresh_interval default = %v", cfg.OIDC.JWKSRefreshInterval.Duration)
	}
	if cfg.Hindsight.APIKeyEnv != config.DefaultAPIKeyEnv {
		t.Errorf("api_key_env default = %q", cfg.Hindsight.APIKeyEnv)
	}
	if !reflect.DeepEqual(cfg.Authorization.Routes, config.DefaultRoutes()) {
		t.Errorf("omitted routes must use the default table")
	}
	if !reflect.DeepEqual(cfg.Hindsight.BlockedPathPrefixes, []string{"/mcp", "/ui", "/docs", "/redoc", "/openapi.json"}) {
		t.Errorf("blocked prefixes default = %v", cfg.Hindsight.BlockedPathPrefixes)
	}
	if cfg.Headers.UserIDHeader != "x-user-id" || cfg.Headers.TraceIDHeader != "x-trace-id" {
		t.Errorf("header defaults = %+v", cfg.Headers)
	}
	if cfg.Observability.LogLevel != "info" {
		t.Errorf("log_level default = %q", cfg.Observability.LogLevel)
	}
	// Inline key fallback (TC-CONFIG-06a).
	if cfg.Hindsight.APIKey != "inline-key" {
		t.Errorf("APIKey = %q, want inline-key", cfg.Hindsight.APIKey)
	}
}

// TestEnvOverrides covers TC-CONFIG-01: env vars override YAML values, lists
// split on commas and trim, durations/ints parse, and malformed values produce
// errors naming the env var.
func TestEnvOverrides(t *testing.T) {
	isolateEnv(t)
	path := writeConfig(t, minimalConfig)
	t.Setenv("HINDSIGHT_OIDC_HINDSIGHT_BASE_URL", "http://env-upstream:9999")
	t.Setenv("HINDSIGHT_OIDC_OIDC_AUDIENCES", "https://a.example, https://b.example")
	t.Setenv("HINDSIGHT_OIDC_SERVER_ALLOWED_METHODS", "GET, POST")
	t.Setenv("HINDSIGHT_OIDC_SERVER_MAX_REQUEST_BODY_BYTES", "2048")
	t.Setenv("HINDSIGHT_OIDC_SERVER_STREAM_RESPONSE_TIMEOUT", "12s")
	t.Setenv("HINDSIGHT_OIDC_OIDC_CLOCK_SKEW", "45s")
	t.Setenv("HINDSIGHT_OIDC_HEADERS_STRIP_PREFIXES", "x-a-, x-b-")
	t.Setenv("HINDSIGHT_OIDC_AUTHORIZATION_SCOPE_CLAIM_NAMES", "scope, custom")
	t.Setenv("HINDSIGHT_OIDC_OBSERVABILITY_LOG_LEVEL", "debug")

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Hindsight.BaseURL != "http://env-upstream:9999" {
		t.Errorf("base_url = %q", cfg.Hindsight.BaseURL)
	}
	if !reflect.DeepEqual(cfg.OIDC.Audiences, []string{"https://a.example", "https://b.example"}) {
		t.Errorf("audiences = %v", cfg.OIDC.Audiences)
	}
	if !reflect.DeepEqual(cfg.Server.AllowedMethods, []string{"GET", "POST"}) {
		t.Errorf("allowed_methods = %v", cfg.Server.AllowedMethods)
	}
	if *cfg.Server.MaxRequestBodyBytes != 2048 {
		t.Errorf("max_request_body_bytes = %d", *cfg.Server.MaxRequestBodyBytes)
	}
	if cfg.Server.StreamResponseTimeout.Duration != 12*time.Second {
		t.Errorf("stream_response_timeout = %v", cfg.Server.StreamResponseTimeout.Duration)
	}
	if cfg.OIDC.ClockSkew.Duration != 45*time.Second {
		t.Errorf("clock_skew = %v", cfg.OIDC.ClockSkew.Duration)
	}
	if !reflect.DeepEqual(cfg.Headers.StripPrefixes, []string{"x-a-", "x-b-"}) {
		t.Errorf("strip_prefixes = %v", cfg.Headers.StripPrefixes)
	}
	if !reflect.DeepEqual(cfg.Authorization.ScopeClaimNames, []string{"scope", "custom"}) {
		t.Errorf("scope_claim_names = %v", cfg.Authorization.ScopeClaimNames)
	}
	if cfg.Observability.LogLevel != "debug" {
		t.Errorf("log_level = %q", cfg.Observability.LogLevel)
	}
}

func TestEnvOverrideErrorsNameVariable(t *testing.T) {
	cases := []struct {
		env  string
		val  string
		want string
	}{
		{"HINDSIGHT_OIDC_SERVER_MAX_REQUEST_BODY_BYTES", "abc", "HINDSIGHT_OIDC_SERVER_MAX_REQUEST_BODY_BYTES"},
		{"HINDSIGHT_OIDC_OIDC_CLOCK_SKEW", "notaduration", "HINDSIGHT_OIDC_OIDC_CLOCK_SKEW"},
		{"HINDSIGHT_OIDC_SERVER_MAX_HEADER_BYTES", "x", "HINDSIGHT_OIDC_SERVER_MAX_HEADER_BYTES"},
	}
	for _, tc := range cases {
		t.Run(tc.env, func(t *testing.T) {
			isolateEnv(t)
			path := writeConfig(t, minimalConfig)
			t.Setenv(tc.env, tc.val)
			_, err := config.Load(path)
			if err == nil {
				t.Fatalf("expected error for %s=%q", tc.env, tc.val)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name env var %s", err, tc.want)
			}
		})
	}
}

// TestEmptyEnvTreatedAsUnset covers TC-CONFIG-02.
func TestEmptyEnvTreatedAsUnset(t *testing.T) {
	isolateEnv(t)
	path := writeConfig(t, minimalConfig)
	t.Setenv("HINDSIGHT_OIDC_SERVER_LISTEN_ADDR", "")
	t.Setenv("HINDSIGHT_OIDC_HINDSIGHT_BASE_URL", "")
	t.Setenv("HINDSIGHT_OIDC_OIDC_AUDIENCES", "")
	t.Setenv("HINDSIGHT_OIDC_OIDC_CLOCK_SKEW", "")
	t.Setenv("HINDSIGHT_OIDC_HEADERS_STRIP_PREFIXES", "")

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("empty env vars must be treated as unset: %v", err)
	}
	if cfg.Server.ListenAddr != "127.0.0.1:8080" {
		t.Errorf("listen_addr = %q", cfg.Server.ListenAddr)
	}
	if cfg.Hindsight.BaseURL != "http://upstream:8888" {
		t.Errorf("base_url = %q", cfg.Hindsight.BaseURL)
	}
	if cfg.OIDC.ClockSkew.Duration != 30*time.Second {
		t.Errorf("clock_skew = %v", cfg.OIDC.ClockSkew.Duration)
	}
	if !reflect.DeepEqual(cfg.Headers.StripPrefixes, []string{"x-hindsight-"}) {
		t.Errorf("strip_prefixes = %v", cfg.Headers.StripPrefixes)
	}
	// Empty API-key env var falls back to the inline key.
	if cfg.Hindsight.APIKey != "inline-test-key" {
		t.Errorf("APIKey = %q", cfg.Hindsight.APIKey)
	}
}

// TestStrictUnknownFields covers TC-CONFIG-03.
func TestStrictUnknownFields(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			"unknown top-level key",
			`
unknown_key: 1
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
  api_key: "inline-test-key"
`,
			"unknown_key",
		},
		{
			"unknown nested key",
			`
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
  base_ur: "http://typo:8888"
  api_key: "inline-test-key"
`,
			"base_ur",
		},
		{
			"unknown field inside route",
			`
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
  api_key: "inline-test-key"
authorization:
  routes:
    - methods: ["GET"]
      path: "/v1/x"
      scope: "memory:read"
      scopes: ["memory:read"]
`,
			"scopes",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateEnv(t)
			_, err := config.Load(writeConfig(t, tc.yaml))
			if err == nil {
				t.Fatalf("expected unknown-field error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name unknown key %q", err, tc.want)
			}
		})
	}
}

// TestValidationMatrix covers TC-CONFIG-04 plus the pinned explicit-empty
// routes behavior.
func TestValidationMatrix(t *testing.T) {
	base := `
server:
  listen_addr: ":8080"
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
  api_key: "inline-test-key"
`
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{
			"ftp base url",
			`
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "ftp://x"
  api_key: "inline-test-key"
`,
			"hindsight.base_url",
		},
		{
			"empty audiences",
			`
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: []
hindsight:
  base_url: "http://upstream:8888"
  api_key: "inline-test-key"
`,
			"oidc.audiences",
		},
		{
			"negative clock_skew",
			`
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
  clock_skew: "-5s"
hindsight:
  base_url: "http://upstream:8888"
  api_key: "inline-test-key"
`,
			"oidc.clock_skew",
		},
		{
			"zero stream_response_timeout",
			`
server:
  stream_response_timeout: "0s"
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
  api_key: "inline-test-key"
`,
			"server.stream_response_timeout",
		},
		{
			"route missing methods",
			base + `
authorization:
  routes:
    - path: "/v1/x"
      scope: "memory:read"
`,
			"methods",
		},
		{
			"route missing path",
			base + `
authorization:
  routes:
    - methods: ["GET"]
      scope: "memory:read"
`,
			"path",
		},
		{
			"route missing scope",
			base + `
authorization:
  routes:
    - methods: ["GET"]
      path: "/v1/x"
`,
			"scope",
		},
		{
			"route path not starting with slash",
			base + `
authorization:
  routes:
    - methods: ["GET"]
      path: "v1/x"
      scope: "memory:read"
`,
			"must start with",
		},
		{
			"route invalid pattern",
			base + `
authorization:
  routes:
    - methods: ["GET"]
      path: "/a/*/b"
      scope: "memory:read"
`,
			"invalid",
		},
		{
			"explicit empty routes list",
			base + `
authorization:
  routes: []
`,
			"authorization.routes must contain at least one route",
		},
		{
			"blocked prefix not starting with slash",
			`
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
  api_key: "inline-test-key"
  blocked_path_prefixes: ["mcp"]
`,
			"hindsight.blocked_path_prefixes",
		},
		{
			"unknown method in allowed_methods",
			`
server:
  allowed_methods: ["GET", "GE T"]
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
  api_key: "inline-test-key"
`,
			"valid HTTP method",
		},
		{
			"empty subject_claim",
			base + `
authorization:
  subject_claim: ""
`,
			"authorization.subject_claim must not be empty",
		},
		{
			"invalid jwks_url",
			`
oidc:
  issuer_url: "https://id.logarithmus.ch"
  jwks_url: "not-a-url"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
  api_key: "inline-test-key"
`,
			"oidc.jwks_url",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			isolateEnv(t)
			_, err := config.Load(writeConfig(t, tc.yaml))
			if err == nil {
				t.Fatalf("expected validation error %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}

	t.Run("valid config with explicit routes and listen addr", func(t *testing.T) {
		isolateEnv(t)
		_, err := config.Load(writeConfig(t, `
server:
  listen_addr: ":9090"
  allowed_methods: ["GET", "POST"]
  max_request_body_bytes: 0
oidc:
  issuer_url: "https://id.logarithmus.ch"
  jwks_url: "https://id.logarithmus.ch/jwks.json"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "https://upstream:8888"
  api_key: "inline-test-key"
  blocked_path_prefixes: []
authorization:
  routes:
    - methods: ["GET"]
      path: "/v1/x/*"
      scope: "memory:read"
headers:
  strip_prefixes: ["x-foo-"]
observability:
  log_level: "warn"
`))
		if err != nil {
			t.Fatalf("valid config rejected: %v", err)
		}
	})

	t.Run("valid default config loads", func(t *testing.T) {
		isolateEnv(t)
		_, err := config.Load(writeConfig(t, base))
		if err != nil {
			t.Fatalf("valid config rejected: %v", err)
		}
	})
}

// TestMissingAPIKeyFailsGenerically covers TC-CONFIG-05.
func TestMissingAPIKeyFailsGenerically(t *testing.T) {
	t.Run("default env var", func(t *testing.T) {
		isolateEnv(t)
		_, err := config.Load(writeConfig(t, `
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
`))
		if err == nil {
			t.Fatal("expected missing API key error")
		}
		if !strings.Contains(err.Error(), "HINDSIGHT_API_KEY") {
			t.Fatalf("error %q should name HINDSIGHT_API_KEY", err)
		}
	})

	t.Run("custom env var", func(t *testing.T) {
		isolateEnv(t)
		_, err := config.Load(writeConfig(t, `
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
  api_key_env: "HINDSIGHT_OIDC_TEST_MISSING_KEY_XYZ"
`))
		if err == nil {
			t.Fatal("expected missing API key error")
		}
		if !strings.Contains(err.Error(), "HINDSIGHT_OIDC_TEST_MISSING_KEY_XYZ") {
			t.Fatalf("error %q should name the configured env var", err)
		}
		if strings.Contains(err.Error(), "Bearer") {
			t.Fatalf("error %q should be generic", err)
		}
	})
}

// TestInlineKeyAndEnvPrecedence covers TC-CONFIG-06.
func TestInlineKeyAndEnvPrecedence(t *testing.T) {
	t.Run("inline only", func(t *testing.T) {
		isolateEnv(t)
		cfg, err := config.Load(writeConfig(t, `
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
  api_key: "inline-secret-value"
`))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Hindsight.APIKey != "inline-secret-value" {
			t.Fatalf("APIKey = %q, want inline key", cfg.Hindsight.APIKey)
		}
	})

	t.Run("env wins over inline", func(t *testing.T) {
		isolateEnv(t)
		t.Setenv(config.DefaultAPIKeyEnv, "env-secret-value")
		cfg, err := config.Load(writeConfig(t, `
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
  api_key: "inline-secret-value"
`))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Hindsight.APIKey != "env-secret-value" {
			t.Fatalf("APIKey = %q, want env key", cfg.Hindsight.APIKey)
		}
	})

	t.Run("custom api_key_env", func(t *testing.T) {
		isolateEnv(t)
		t.Setenv("MY_CUSTOM_HINDSIGHT_KEY", "custom-env-value")
		cfg, err := config.Load(writeConfig(t, `
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
  api_key_env: "MY_CUSTOM_HINDSIGHT_KEY"
`))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Hindsight.APIKey != "custom-env-value" {
			t.Fatalf("APIKey = %q, want custom-env-value", cfg.Hindsight.APIKey)
		}
	})

	t.Run("errors never contain the inline key", func(t *testing.T) {
		isolateEnv(t)
		const secret = "inline-secret-must-not-leak"
		_, err := config.Load(writeConfig(t, `
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: []
hindsight:
  base_url: "ftp://bad"
  api_key: "`+secret+`"
`))
		if err == nil {
			t.Fatal("expected validation error")
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("validation error leaked inline key: %v", err)
		}
	})
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := config.Load(filepath.Join(t.TempDir(), "does-not-exist.yaml")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoadMalformedYAML(t *testing.T) {
	isolateEnv(t)
	_, err := config.Load(writeConfig(t, "server:\n  listen_addr: [unclosed\n"))
	if err == nil {
		t.Fatal("expected error for malformed YAML")
	}
	if !strings.Contains(err.Error(), "parse config file") {
		t.Fatalf("error = %v, want parse error", err)
	}
}

func TestLoadMalformedDurationYAML(t *testing.T) {
	isolateEnv(t)
	_, err := config.Load(writeConfig(t, `
server:
  read_header_timeout: "5 bananas"
oidc:
  issuer_url: "https://id.logarithmus.ch"
  audiences: ["https://memory.int.logarithmus.ch"]
hindsight:
  base_url: "http://upstream:8888"
  api_key: "inline-test-key"
`))
	if err == nil {
		t.Fatal("expected invalid duration error")
	}
	if !strings.Contains(err.Error(), "invalid duration") {
		t.Fatalf("error = %v", err)
	}
}
