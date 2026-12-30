// Package headers implements ingress header sanitization and upstream
// header injection for the hindsight-oidc companion proxy (specification
// FR-3).
//
// Security properties:
//   - All incoming headers matching any configured strip prefix (default
//     "x-hindsight-") and every case variant of the configured user-id header
//     (default "x-user-id") are removed before injection, case-insensitively,
//     so a client cannot spoof a trusted identity (TC-HDR-01/02/03).
//   - The client's Authorization header is unconditionally overwritten with
//     the Hindsight tenant API key; the key is never logged and never appears
//     in error values (TC-HDR-04).
//   - Exactly one user-id header is emitted with the verified subject claim.
package headers

import (
	"log/slog"
	"net/http"
	"strings"
)

// Default header names and prefixes, mirroring the `headers:` block of
// config.example.yaml.
const (
	DefaultUserIDHeader  = "x-user-id"
	DefaultStripPrefix   = "x-hindsight-"
	DefaultTraceIDHeader = "x-trace-id"
	defaultMaxTraceIDLen = 128
)

// Options configures header names and strip prefixes. Empty fields are
// replaced by the defaults in New.
type Options struct {
	// UserIDHeader is the trusted identity header injected upstream (and
	// stripped from client requests, all case variants).
	UserIDHeader string
	// StripPrefixes lists case-insensitive header prefixes removed from
	// every ingress request before anything is injected.
	StripPrefixes []string
	// TraceIDHeader receives the resolved trace id (upstream and response).
	TraceIDHeader string
	// TraceIDIncomingHeaders lists incoming headers checked in order; the
	// first valid value is reused (traceparent contributes its 32-hex
	// trace-id field); otherwise a UUIDv4 is generated.
	TraceIDIncomingHeaders []string
}

// DefaultOptions returns Options matching config.example.yaml.
func DefaultOptions() Options {
	return Options{
		UserIDHeader:           DefaultUserIDHeader,
		StripPrefixes:          []string{DefaultStripPrefix},
		TraceIDHeader:          DefaultTraceIDHeader,
		TraceIDIncomingHeaders: []string{"x-trace-id", "x-request-id", "traceparent"},
	}
}

// Processor sanitizes ingress headers and injects trusted upstream
// headers. It is stateless per request and safe for concurrent use.
type Processor struct {
	opts Options
	// apiKey is the Hindsight API key injected as "Authorization: Bearer
	// <key>". It must never be logged or embedded in returned error values.
	apiKey string
	logger *slog.Logger
	// prefixes holds StripPrefixes lowercased for case-insensitive matching.
	prefixes          []string
	userIDHeaderLower string
}

// New builds a Processor. apiKey is required and used only for the upstream
// Authorization header; it is never logged. A nil logger disables logging.
func New(opts Options, apiKey string, logger *slog.Logger) *Processor {
	if opts.UserIDHeader == "" {
		opts.UserIDHeader = DefaultUserIDHeader
	}
	if opts.StripPrefixes == nil {
		opts.StripPrefixes = []string{DefaultStripPrefix}
	}
	if opts.TraceIDHeader == "" {
		opts.TraceIDHeader = DefaultTraceIDHeader
	}
	if opts.TraceIDIncomingHeaders == nil {
		opts.TraceIDIncomingHeaders = []string{"x-trace-id", "x-request-id", "traceparent"}
	}
	prefixes := make([]string, 0, len(opts.StripPrefixes))
	for _, p := range opts.StripPrefixes {
		if p != "" {
			prefixes = append(prefixes, strings.ToLower(p))
		}
	}
	return &Processor{
		opts:              opts,
		apiKey:            apiKey,
		logger:            logger,
		prefixes:          prefixes,
		userIDHeaderLower: strings.ToLower(opts.UserIDHeader),
	}
}

// UserIDHeader returns the configured trusted identity header name.
func (p *Processor) UserIDHeader() string { return p.opts.UserIDHeader }

// TraceIDHeader returns the configured output trace header name.
func (p *Processor) TraceIDHeader() string { return p.opts.TraceIDHeader }

// StripPhase removes every client-supplied variant of the configured user-id
// header and every header whose name starts with a configured strip prefix,
// case-insensitively and across all occurrences (FR-3.1). Matching is done
// against the raw header map keys so non-canonical spellings (e.g. lowercase
// keys injected directly) are caught too.
//
// The request's Header map is modified in place.
func (p *Processor) StripPhase(r *http.Request) {
	removed := 0
	for key := range r.Header {
		lower := strings.ToLower(key)
		if lower == p.userIDHeaderLower {
			delete(r.Header, key)
			removed++
			continue
		}
		for _, prefix := range p.prefixes {
			if strings.HasPrefix(lower, prefix) {
				// delete() rather than Header.Del: Del canonicalizes the
				// key first, which would miss non-canonical map entries.
				delete(r.Header, key)
				removed++
				break
			}
		}
	}
	if removed > 0 && p.logger != nil {
		p.logger.Debug("headers: stripped untrusted ingress headers", "count", removed)
	}
}
