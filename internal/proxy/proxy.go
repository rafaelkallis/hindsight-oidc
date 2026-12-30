// Package proxy implements the streaming reverse-proxy half of the
// hindsight-oidc companion (specification FR-4): it forwards prepared
// requests to the Hindsight upstream, preserving method, path and raw query
// string, and streams both directions without buffering request or response
// bodies.
//
// Streaming properties:
//
//   - The upstream response body is copied chunk-by-chunk and flushed after
//     every read, so SSE (text/event-stream) and chunked responses reach the
//     client incrementally, never buffered until completion (TC-ROUTE-06/07).
//   - The upstream request is bound to the inbound request's context, so a
//     client disconnect cancels the upstream request promptly and no
//     goroutines or connections are leaked (FR-4.6, TC-ROUTE-11).
//   - There is deliberately NO end-to-end response timeout: StreamResponseTimeout
//     bounds only the wait for upstream response headers (stall detection,
//     TC-ROUTE-12) and maps to 504; an unreachable upstream maps to 502.
//   - The optional request-body cap (server.max_request_body_bytes) runs
//     before upstream headers are sent for known Content-Length, and through
//     a streaming capped reader for unknown-length (chunked) bodies
//     (FR-4.4, TC-ROUTE-10).
package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// DefaultStreamResponseTimeout is used when Options.StreamResponseTimeout is
// zero. It bounds only the wait for upstream response headers.
const DefaultStreamResponseTimeout = 300 * time.Second

// Upstream connection-pool tuning (TC-NFR-04). http.DefaultTransport's
// MaxIdleConnsPerHost of 2 is far too small for a reverse proxy: under load
// every concurrent request beyond two pays a fresh TCP connect + teardown.
const (
	// maxIdleConns caps the total idle connection pool across all hosts.
	maxIdleConns = 200
	// maxIdleConnsPerHost keeps the whole steady-state request rate on a
	// small set of warm keep-alive connections to the (single) upstream.
	maxIdleConnsPerHost = 100
	// idleConnTimeout closes idle pooled connections eventually so half-open
	// connections behind NAT/LBs do not accumulate forever.
	idleConnTimeout = 90 * time.Second
	// bodyCopyBufferSize is the per-read streaming buffer (32 KiB).
	bodyCopyBufferSize = 32 * 1024
)

// StatusClientClosedRequest is the non-standard status recorded (and logged)
// when the client disconnects before a response can be produced.
const StatusClientClosedRequest = 499

// Machine-readable proxy outcome reasons (specification section 2 /
// FR-4.4/4.5). They appear in the JSON error body and the access log.
const (
	// ReasonNone means the response completed normally.
	ReasonNone = ""
	// ReasonRequestBodyTooLarge maps to 413 request_body_too_large.
	ReasonRequestBodyTooLarge = "request_body_too_large"
	// ReasonUpstreamError maps to 502 Bad Gateway.
	ReasonUpstreamError = "upstream_error"
	// ReasonUpstreamTimeout maps to 504 Gateway Timeout.
	ReasonUpstreamTimeout = "upstream_timeout"
	// ReasonClientCanceled means the inbound client disconnected.
	ReasonClientCanceled = "client_canceled"
)

// errBodyTooLarge is returned by uploadReader when a chunked/unknown-length
// body exceeds the configured cap; it aborts the upstream request.
var errBodyTooLarge = errors.New("proxy: request body exceeds the configured cap")

// Options configures a Proxy.
type Options struct {
	// BaseURL is the hindsight.base_url root; request paths and raw query
	// strings are appended to it. Required.
	BaseURL string
	// StreamResponseTimeout bounds the wait for upstream response HEADERS.
	// It does not bound the response body. Zero selects
	// DefaultStreamResponseTimeout.
	StreamResponseTimeout time.Duration
	// Logger receives upstream failures; a nil logger falls back to
	// slog.Default().
	Logger *slog.Logger
}

// Proxy forwards prepared requests to the Hindsight upstream. It is safe for
// concurrent use.
type Proxy struct {
	target    *url.URL
	transport *http.Transport
	client    *http.Client
	logger    *slog.Logger
}

// Result describes the outcome of one Forward call for the access log.
type Result struct {
	// Status is the HTTP status sent to the client (499 when the client
	// disconnected before a response could be written; 0 if nothing was
	// written because the client was already gone after headers).
	Status int
	// UpstreamStatus is the status received from the upstream, or 0 when no
	// upstream response was received.
	UpstreamStatus int
	// BytesIn is the number of request-body bytes read from the client.
	BytesIn int64
	// Reason is "" on success or one of the Reason* constants.
	Reason string
	// Err is the underlying cause (never written to clients or logs with
	// secrets; kept for tests/debugging).
	Err error
}

// New builds a Proxy for the given base URL.
func New(opts Options) (*Proxy, error) {
	if opts.BaseURL == "" {
		return nil, errors.New("proxy: base URL is required")
	}
	target, err := url.Parse(opts.BaseURL)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		return nil, fmt.Errorf("proxy: base URL %q is not a valid absolute http(s) URL", opts.BaseURL)
	}
	timeout := opts.StreamResponseTimeout
	if timeout <= 0 {
		timeout = DefaultStreamResponseTimeout
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Connection pooling (TC-NFR-04): without this, under load every request
	// beyond two concurrent ones to the same upstream opens a fresh TCP
	// connection and tears it down again (TIME_WAIT storm). All other
	// timeouts are inherited from DefaultTransport and not weakened; only
	// the pool sizing differs. ResponseHeaderTimeout is set explicitly.
	transport.MaxIdleConns = maxIdleConns
	transport.MaxIdleConnsPerHost = maxIdleConnsPerHost
	transport.IdleConnTimeout = idleConnTimeout
	// Stall detection: if the upstream accepts the connection but never
	// produces response headers, give up after the configured timeout and
	// return 504 instead of hanging the client forever (TC-ROUTE-12).
	transport.ResponseHeaderTimeout = timeout
	// A transparent proxy must pass bodies through byte-for-byte: do not
	// inject Accept-Encoding or transparently decompress upstream responses.
	transport.DisableCompression = true

	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Proxy{
		target:    target,
		transport: transport,
		client: &http.Client{
			Transport: transport,
			// A reverse proxy must pass redirects through to its client
			// verbatim, never follow them itself.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		logger: logger,
	}, nil
}

// Transport exposes the tuned upstream transport for inspection by tests
// (TC-NFR-04). Callers must not mutate it.
func (p *Proxy) Transport() *http.Transport { return p.transport }

// hopHeaders are HTTP/1.1 hop-by-hop headers that must not be forwarded by
// a proxy (RFC 7230 section 6.1).
var hopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// removeHopHeaders deletes hop-by-hop headers, including any headers named
// in the Connection header itself (RFC 7230 section 6.1). The Connection
// values are read BEFORE the Connection header is deleted.
func removeHopHeaders(h http.Header) {
	for _, connVal := range h.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(tok); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopHeaders {
		h.Del(name)
	}
}

// uploadReader counts bytes read from the inbound request body and enforces
// the optional streaming cap when the body length is unknown (chunked). It is
// read from the transport's write goroutine, so its state is atomic.
type uploadReader struct {
	r        io.ReadCloser
	max      int64
	read     atomic.Int64
	exceeded atomic.Bool
}

// Read implements io.Reader. When max > 0 and the stream would exceed max
// bytes, it marks exceeded, returns errBodyTooLarge, and never consumes more
// than one byte past the cap.
func (u *uploadReader) Read(p []byte) (int, error) {
	if u.r == nil {
		return 0, io.EOF
	}
	if u.max > 0 {
		remaining := u.max - u.read.Load()
		if remaining <= 0 {
			// The cap is reached: peek one byte to detect an overrun without
			// buffering the rest of the body.
			var one [1]byte
			n, err := u.r.Read(one[:])
			if n > 0 {
				u.exceeded.Store(true)
				return 0, errBodyTooLarge
			}
			return 0, err
		}
		if int64(len(p)) > remaining+1 {
			p = p[:remaining+1]
		}
	}
	n, err := u.r.Read(p)
	if n > 0 {
		total := u.read.Add(int64(n))
		if u.max > 0 && total > u.max {
			u.read.Add(-int64(n))
			u.exceeded.Store(true)
			return 0, errBodyTooLarge
		}
	}
	return n, err
}

// Forward sends the (already authenticated, stripped, injected) request to
// the upstream and streams the response back to the client.
//
// maxRequestBodyBytes is the per-request body cap (server.max_request_body_bytes,
// 0 = unlimited). A known Content-Length above the cap is rejected with 413
// before contacting the upstream; an unknown-length body streams through a
// capped reader and, if the cap is exceeded before the response is written,
// aborts the upstream request and returns 413; if the response already
// started, the connection is terminated (FR-4.4).
//
// Forward takes ownership of resp.Body and always closes it after draining.
func (p *Proxy) Forward(w http.ResponseWriter, r *http.Request, maxRequestBodyBytes int64) Result {
	// Known-length pre-check: reject before dialing the upstream.
	if maxRequestBodyBytes > 0 && r.ContentLength > maxRequestBodyBytes {
		return writeTooLarge(w, 0)
	}

	var (
		body   io.Reader
		upload *uploadReader
	)
	if r.Body != nil && r.Body != http.NoBody {
		upload = &uploadReader{r: r.Body}
		if maxRequestBodyBytes > 0 && r.ContentLength < 0 {
			// Unknown length (chunked): enforce the cap while streaming.
			upload.max = maxRequestBodyBytes
		}
		body = upload
	}

	outReq, err := p.buildOutbound(r, body)
	if err != nil {
		return p.writeGatewayError(w, http.StatusBadGateway, ReasonUpstreamError, "build upstream request", err, 0)
	}

	resp, err := p.client.Do(outReq) //nolint:gosec // target URL is operator-configured hindsight.base_url, not request input
	if err != nil {
		bytesIn := uploadBytes(upload)
		if upload != nil && upload.exceeded.Load() {
			return writeTooLarge(w, bytesIn)
		}
		if errors.Is(err, errBodyTooLarge) || errors.Is(err, context.Canceled) && r.Context().Err() != nil {
			if errors.Is(err, errBodyTooLarge) || (upload != nil && upload.exceeded.Load()) {
				return writeTooLarge(w, bytesIn)
			}
			return Result{Status: StatusClientClosedRequest, BytesIn: bytesIn, Reason: ReasonClientCanceled, Err: err}
		}
		status, reason, msg := http.StatusBadGateway, ReasonUpstreamError, "upstream request failed"
		if isTimeout(err) {
			status, reason, msg = http.StatusGatewayTimeout, ReasonUpstreamTimeout, "upstream response header timeout"
		}
		return p.writeGatewayError(w, status, reason, msg, err, bytesIn)
	}
	defer resp.Body.Close() //nolint:errcheck // drain-then-close is handled by copyBody

	bytesIn := uploadBytes(upload)
	// The capped reader may have tripped while the upstream was already
	// sending headers (early response). No response byte has been written to
	// the client yet, so returning 413 is still possible; abort upstream.
	if upload != nil && upload.exceeded.Load() {
		return writeTooLarge(w, bytesIn)
	}

	// Copy response headers (minus hop-by-hop), then stream the body.
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	removeHopHeaders(w.Header())
	w.WriteHeader(resp.StatusCode)

	writeErr := copyBody(w, resp.Body)
	if upload != nil && upload.exceeded.Load() {
		// The response started before the request-body cap was exceeded:
		// terminate the connection rather than sending a misleading 200
		// (FR-4.4). net/http recovers http.ErrAbortHandler and closes the
		// connection.
		panic(http.ErrAbortHandler)
	}
	res := Result{
		Status:         resp.StatusCode,
		UpstreamStatus: resp.StatusCode,
		BytesIn:        bytesIn,
	}
	if writeErr != nil {
		// The client is gone mid-stream: report so the access log records
		// the cancellation; the request context teardown cancels upstream.
		res.Reason = ReasonClientCanceled
		res.Err = writeErr
	}
	return res
}

// uploadBytes returns the number of request-body bytes read so far.
func uploadBytes(u *uploadReader) int64 {
	if u == nil {
		return 0
	}
	return u.read.Load()
}

// buildOutbound constructs the upstream request: same method and context as
// the inbound request (so client disconnects cancel it), path+raw query
// joined onto the base URL, headers minus hop-by-hop.
func (p *Proxy) buildOutbound(r *http.Request, body io.Reader) (*http.Request, error) {
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, p.upstreamURL(r).String(), body) //nolint:gosec // target URL is operator-configured hindsight.base_url, not request input
	if err != nil {
		return nil, err
	}
	outReq.Header = r.Header.Clone()
	removeHopHeaders(outReq.Header)
	// Content-Length is controlled by the field, never by a (possibly stale)
	// header map entry.
	outReq.Header.Del("Content-Length")
	if body != nil {
		outReq.ContentLength = r.ContentLength
	}
	// Host must be the upstream's, not the client's.
	outReq.Host = ""
	return outReq, nil
}

// upstreamURL joins the inbound path and raw query onto the configured base
// URL without cleaning the path (a proxy must not silently rewrite /a/../b).
func (p *Proxy) upstreamURL(r *http.Request) *url.URL {
	u := *p.target
	u.Path = joinPath(p.target.Path, r.URL.Path)
	if r.URL.RawPath != "" {
		u.RawPath = joinPath(p.target.RawPath, r.URL.RawPath)
	} else {
		u.RawPath = ""
	}
	u.RawQuery = r.URL.RawQuery
	return &u
}

// joinPath concatenates two URL path segments, avoiding double or missing
// slashes, without cleaning dot segments.
func joinPath(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	case strings.HasSuffix(a, "/") && strings.HasPrefix(b, "/"):
		return a + b[1:]
	case !strings.HasSuffix(a, "/") && !strings.HasPrefix(b, "/"):
		return a + "/" + b
	default:
		return a + b
	}
}

// copyBody streams the upstream body to the client, flushing after every
// read so SSE events and chunked data arrive incrementally (TC-ROUTE-06/07).
// It drains the body to EOF so the transport can reuse the connection
// (TC-NFR-04); a write error means the client is gone, so reading stops and
// the request context cancellation tears the upstream connection down.
func copyBody(w http.ResponseWriter, body io.Reader) error {
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, bodyCopyBufferSize)
	for {
		n, readErr := body.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return writeErr
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			// Transport error mid-stream (upstream reset/aborted).
			return readErr
		}
	}
}

// writeTooLarge writes the 413 JSON error and returns the corresponding
// Result.
func writeTooLarge(w http.ResponseWriter, bytesIn int64) Result {
	WriteJSONError(w, http.StatusRequestEntityTooLarge, ReasonRequestBodyTooLarge)
	return Result{
		Status:  http.StatusRequestEntityTooLarge,
		BytesIn: bytesIn,
		Reason:  ReasonRequestBodyTooLarge,
		Err:     errBodyTooLarge,
	}
}

// writeGatewayError responds with the JSON error body and logs the underlying
// cause cleanly (status + cause only — never headers, query strings, or
// bodies).
func (p *Proxy) writeGatewayError(w http.ResponseWriter, status int, reason, msg string, cause error, bytesIn int64) Result {
	p.logUpstreamError(msg, status, cause)
	WriteJSONError(w, status, reason)
	return Result{Status: status, BytesIn: bytesIn, Reason: reason, Err: cause}
}

// logUpstreamError logs an upstream failure without URL/query strings: only
// the status and the unwrapped transport cause.
func (p *Proxy) logUpstreamError(msg string, status int, err error) {
	cause := err.Error()
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		cause = ue.Err.Error()
	}
	p.logger.Error("proxy: "+msg, "status", status, "error", cause)
}

// WriteJSONError writes the companion-standard error body
// {"error":"<reason>"} with Content-Type application/json.
func WriteJSONError(w http.ResponseWriter, status int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"error":"`+reason+`"}`)
}

// isTimeout reports whether err is a deadline/timeout failure (as opposed to
// a connection refusal or reset).
func isTimeout(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, context.DeadlineExceeded)
}
