package server

import (
	"fmt"
	"log/slog"

	"github.com/rafaelkallis/hindsight-oidc/internal/authz"
	"github.com/rafaelkallis/hindsight-oidc/internal/config"
	"github.com/rafaelkallis/hindsight-oidc/internal/headers"
	"github.com/rafaelkallis/hindsight-oidc/internal/oidc"
)

// BuildRuntimeConfig turns a validated *config.Config into the pipeline's
// immutable runtime snapshot. It reads only the reloadable configuration
// surface (authorization.*, hindsight.blocked_path_prefixes, hindsight API
// key, headers.*, server.allowed_methods, server.max_request_body_bytes);
// restart-only settings (oidc.*, hindsight.base_url, listen/timeouts/limits,
// observability paths) are bound once at startup by main. The OIDC validator
// is shared across reloads.
func BuildRuntimeConfig(c *config.Config, validator *oidc.Validator, logger *slog.Logger) (*RuntimeConfig, error) {
	rules := make([]authz.Rule, 0, len(c.Authorization.Routes))
	for _, r := range c.Authorization.Routes {
		rules = append(rules, authz.Rule{Methods: r.Methods, Path: r.Path, Scope: r.Scope})
	}
	policy, err := authz.NewPolicy(rules)
	if err != nil {
		return nil, fmt.Errorf("build route policy: %w", err)
	}
	hdr := headers.New(headers.Options{
		UserIDHeader:           c.Headers.UserIDHeader,
		StripPrefixes:          c.Headers.StripPrefixes,
		TraceIDHeader:          c.Headers.TraceIDHeader,
		TraceIDIncomingHeaders: c.Headers.TraceIDIncomingHeaders,
	}, c.Hindsight.APIKey, logger)

	var maxBody int64
	if c.Server.MaxRequestBodyBytes != nil {
		maxBody = *c.Server.MaxRequestBodyBytes
	}
	allowed := append([]string(nil), c.Server.AllowedMethods...)
	blocked := append([]string(nil), c.Hindsight.BlockedPathPrefixes...)
	scopeClaims := append([]string(nil), c.Authorization.ScopeClaimNames...)

	return &RuntimeConfig{
		Validator:           validator,
		Policy:              policy,
		Headers:             hdr,
		AllowedMethods:      allowed,
		MaxRequestBodyBytes: maxBody,
		BlockedPathPrefixes: blocked,
		SubjectClaim:        c.Authorization.SubjectClaim,
		ScopeClaimNames:     scopeClaims,
		TraceIDHeader:       c.Headers.TraceIDHeader,
	}, nil
}
