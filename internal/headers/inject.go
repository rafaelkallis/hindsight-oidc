package headers

import (
	"net/http"
	"strings"
)

// InjectPhase writes the trusted upstream headers into header:
//
//   - Authorization: Bearer <apiKey> — unconditional overwrite, so the client
//     bearer token (or anything the strip phase missed) can never leak
//     upstream (FR-3.2, TC-HDR-04).
//   - The user-id header with subject, exactly once (FR-3.3, TC-HDR-01/02).
//
// The trace header is set by the caller from ResolveTraceID so the same value
// can be echoed in the response (FR-3.4, TC-HDR-05/06).
//
// The API key is never logged and never appears in returned errors.
func (p *Processor) InjectPhase(header http.Header, subject string) {
	// Service auth: overwrite, never append.
	header.Set("Authorization", "Bearer "+p.apiKey)
	// Trusted identity: Set semantics guarantee exactly one value.
	header.Set(p.opts.UserIDHeader, subject)
}

// ResolveTraceID determines the trace id for a request per FR-3.4: the first
// valid incoming header in TraceIDIncomingHeaders order is reused (traceparent
// contributes its 32-hex trace-id field); otherwise a UUIDv4 is generated.
func (p *Processor) ResolveTraceID(header http.Header) string {
	for _, name := range p.opts.TraceIDIncomingHeaders {
		v := header.Get(name)
		if v == "" {
			continue
		}
		if strings.EqualFold(name, "traceparent") {
			if traceID := parseTraceparent(v); validTraceID(traceID) {
				return traceID
			}
			continue
		}
		if validTraceID(v) {
			return v
		}
	}
	id := newUUIDv4()
	if p.logger != nil {
		p.logger.Debug("headers: generated trace id", "trace_id", id)
	}
	return id
}

// parseTraceparent extracts the 32-hex trace-id portion of a W3C traceparent
// header value ("00-<32 hex>-<16 hex>-<2 hex>"). It returns "" for anything
// malformed, including the forbidden versions fe and ff. Only the trace-id
// segment is extracted; the span id and flags are deliberately ignored.
func parseTraceparent(value string) string {
	parts := strings.Split(strings.TrimSpace(value), "-")
	if len(parts) != 4 {
		return ""
	}
	version := parts[0]
	if version == "fe" || version == "ff" {
		return ""
	}
	traceID := parts[1]
	if len(traceID) != 32 {
		return ""
	}
	for _, c := range traceID {
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return ""
		}
	}
	// All-zero trace ids are invalid per the W3C spec.
	if strings.Trim(traceID, "0") == "" {
		return ""
	}
	return traceID
}

// validTraceID applies FR-3.4's sanity check: non-empty, at most 128 bytes,
// and only printable ASCII without whitespace/control characters (0x21-0x7E).
func validTraceID(v string) bool {
	if v == "" || len(v) > defaultMaxTraceIDLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7E {
			return false
		}
	}
	return true
}

// ResponsePhase sets the resolved trace id on the response headers so the
// caller can correlate the request end-to-end (FR-3.4, TC-HDR-09).
func (p *Processor) ResponsePhase(respHeader http.Header, traceID string) {
	respHeader.Set(p.opts.TraceIDHeader, traceID)
}
