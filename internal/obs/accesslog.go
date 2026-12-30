package obs

import (
	"log/slog"
	"time"
)

// AccessEntry is one request's audit record. It is deliberately a closed set
// of typed fields — it has no place for Authorization headers, tokens, API
// keys, query strings, or bodies — and Log serializes exactly these fields
// and nothing else (FR-6.1).
type AccessEntry struct {
	TraceID        string
	UserID         string
	Method         string
	Path           string
	Route          string
	RequiredScope  string
	Status         int
	UpstreamStatus int
	Latency        time.Duration
	BytesIn        int64
	BytesOut       int64
	Reason         string
}

// AccessLogger emits one structured JSON line per request via slog. Every
// field is a plain string/int/float — nothing can smuggle a header map, token
// or body into the log line.
type AccessLogger struct {
	logger *slog.Logger
}

// NewAccessLogger returns an AccessLogger writing to logger. A nil logger
// falls back to slog.Default().
func NewAccessLogger(logger *slog.Logger) *AccessLogger {
	if logger == nil {
		logger = slog.Default()
	}
	return &AccessLogger{logger: logger}
}

// Log emits exactly one JSON log line for entry, with snake_case keys. The
// user_id field is omitted when unavailable (FR-6.1); reason is emitted only
// for rejections/errors.
func (a *AccessLogger) Log(entry AccessEntry) {
	attrs := []any{
		"trace_id", entry.TraceID,
	}
	if entry.UserID != "" {
		attrs = append(attrs, "user_id", entry.UserID)
	}
	attrs = append(attrs,
		"method", entry.Method,
		"path", entry.Path,
		"route", entry.Route,
		"required_scope", entry.RequiredScope,
		"status", entry.Status,
		"upstream_status", entry.UpstreamStatus,
		"latency_ms", float64(entry.Latency.Nanoseconds())/1e6,
		"bytes_in", entry.BytesIn,
		"bytes_out", entry.BytesOut,
	)
	if entry.Reason != "" {
		attrs = append(attrs, "reason", entry.Reason)
	}
	a.logger.Info("access", attrs...)
}
