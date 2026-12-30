package testutil

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RecordedRequest captures everything a test needs to assert on for a
// request that reached the mock Hindsight upstream: method, path (with raw
// query), headers (including per-header value lists/counts), body bytes,
// Content-Length/Transfer-Encoding framing, the x-user-id multiplicity, and
// whether the client went away before the mock finished writing its response
// (observed via r.Context().Done()).
type RecordedRequest struct {
	Method           string
	Path             string // raw request URI: path + query, as received
	Header           http.Header
	Body             []byte
	ContentLength    int64
	TransferEncoding []string
	UserIDCount      int
	DuplicateUserID  bool
	ReadError        string
	ReceivedAt       time.Time
	Disconnected     bool
}

// BodyString returns the recorded body as a string.
func (r *RecordedRequest) BodyString() string { return string(r.Body) }

// HeaderValues returns all values for the named canonical header.
func (r *RecordedRequest) HeaderValues(name string) []string {
	return r.Header.Values(name)
}

// ResponseBehavior configures what the mock responds with for subsequent
// requests (until replaced by SetResponse again).
type ResponseBehavior struct {
	// Status is the HTTP status code. Default 200.
	Status int
	// Headers are set on the response. Use Transfer-Encoding: chunked here
	// (with a Flusher-based body) or add arbitrary headers.
	Headers map[string]string

	// JSON is marshalled and written as the body with Content-Type
	// application/json. Ignored when SSE, Chunked or Raw is set.
	JSON any

	// SSE, when non-empty, serves a text/event-stream: each element becomes
	// one "data: <line>\n\n" frame, and "[DONE]" is appended unless already
	// present. Chunks are flushed individually so the client observes a real
	// stream, and delays between chunks are interrupted promptly if the
	// client disconnects (the handler watches r.Context().Done()).
	SSE []string
	// SSEDelay is the pause between SSE frames; useful for testing timeouts
	// and incremental streaming. Default 0. Use SSETotalDuration for tests
	// that need a stream spanning a known duration.
	SSEDelay time.Duration
	// SSETotalDuration spreads the SSE frames evenly across this duration
	// (frame gap = duration / (len(SSE)-1)); overrides SSEDelay when non-zero.
	SSETotalDuration time.Duration

	// Chunked writes the body in many small writes with flushes in between,
	// without SSE framing. Ignored when SSE is set.
	Chunked []string
	// ChunkDelay is the pause between Chunked writes; interrupted on client
	// disconnect.
	ChunkDelay time.Duration

	// Raw is written verbatim as the body when neither SSE nor Chunked is
	// set and JSON is nil.
	Raw []byte

	// Stall, when non-zero, makes the handler sleep for that long after
	// recording the request and before writing anything, simulating a hung
	// upstream for header-timeout tests. The sleep is aborted if the client
	// disconnects.
	Stall time.Duration
}

// MockHindsight is an in-process stand-in for the Hindsight API. It records
// every request (headers, body, framing) for assertions and can respond with
// JSON, SSE streams, chunked bodies, or arbitrary status codes. It also
// emulates Hindsight's x-user-id header-forwarding rule: a request carrying
// more than one x-user-id header is flagged (DuplicateUserID) and rejected
// with 400, mirroring "a header sent more than once is not forwarded at all".
type MockHindsight struct {
	server *httptest.Server

	mu       sync.Mutex
	recorded []*RecordedRequest
	response ResponseBehavior
}

// NewMockHindsight starts a mock Hindsight API responding with a trivial JSON
// body until SetResponse changes the behavior. The returned server is already
// serving; use URL() as hindsight.base_url.
func NewMockHindsight() *MockHindsight {
	m := &MockHindsight{
		response: ResponseBehavior{JSON: map[string]any{"status": "ok"}},
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	return m
}

// URL is the mock's base URL.
func (m *MockHindsight) URL() string { return m.server.URL }

// Close shuts the server down.
func (m *MockHindsight) Close() { m.server.Close() }

// SetResponse changes what subsequent requests are answered with.
func (m *MockHindsight) SetResponse(b ResponseBehavior) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.response = b
}

// Recorded returns a snapshot of all requests received so far, oldest first.
func (m *MockHindsight) Recorded() []RecordedRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]RecordedRequest, len(m.recorded))
	for i, r := range m.recorded {
		out[i] = *r
	}
	return out
}

// RecordedCount returns the number of requests received so far.
func (m *MockHindsight) RecordedCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.recorded)
}

// Reset forgets all recorded requests (and keeps the current response).
func (m *MockHindsight) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recorded = nil
}

// WaitForRequests blocks until at least n requests have been recorded or the
// timeout elapses. It returns the requests recorded so far.
func (m *MockHindsight) WaitForRequests(n int, timeout time.Duration) []RecordedRequest {
	deadline := time.Now().Add(timeout)
	for {
		reqs := m.Recorded()
		if len(reqs) >= n {
			return reqs
		}
		if time.Now().After(deadline) {
			return reqs
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// DisconnectedCount returns how many recorded requests observed a client
// disconnect.
func (m *MockHindsight) DisconnectedCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, r := range m.recorded {
		if r.Disconnected {
			n++
		}
	}
	return n
}

// inspectRecord is the JSON shape returned by GET /_inspect on the mock.
type inspectRecord struct {
	Method           string              `json:"method"`
	Path             string              `json:"path"`
	Headers          map[string][]string `json:"headers"`
	Body             string              `json:"body"`
	ContentLength    int64               `json:"content_length"`
	TransferEncoding []string            `json:"transfer_encoding"`
	UserIDCount      int                 `json:"user_id_count"`
	DuplicateUserID  bool                `json:"duplicate_user_id"`
	Disconnected     bool                `json:"disconnected"`
	ReadError        string              `json:"read_error,omitempty"`
	ReceivedAt       time.Time           `json:"received_at"`
}

func (m *MockHindsight) handle(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/_inspect":
		m.handleInspect(w, r)
		return
	case "/_reset":
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		m.Reset()
		w.WriteHeader(http.StatusNoContent)
		return
	case "/_health":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
		return
	}

	rec := &RecordedRequest{
		Method:           r.Method,
		Path:             r.URL.RequestURI(),
		Header:           r.Header.Clone(),
		ContentLength:    r.ContentLength,
		TransferEncoding: append([]string(nil), r.TransferEncoding...),
		UserIDCount:      len(r.Header.Values("x-user-id")),
		ReceivedAt:       time.Now(),
	}
	rec.DuplicateUserID = rec.UserIDCount > 1
	m.mu.Lock()
	m.recorded = append(m.recorded, rec)
	m.mu.Unlock()

	body, readErr := io.ReadAll(r.Body)
	m.mu.Lock()
	rec.Body = body
	if readErr != nil {
		rec.ReadError = readErr.Error()
	}
	m.mu.Unlock()

	if rec.DuplicateUserID {
		// Mirror Hindsight's rule: a header sent more than once is not
		// forwarded and the request is flagged.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"duplicate header: x-user-id"}`))
		return
	}

	m.mu.Lock()
	behavior := m.response
	m.mu.Unlock()

	// Query-string conveniences for the containerized e2e mock (harmless in
	// unit tests, where they are simply forwarded by the companion).
	q := r.URL.Query()
	if v := q.Get("mock_status"); v != "" {
		if code, err := strconv.Atoi(v); err == nil && code >= 100 && code <= 599 {
			behavior.Status = code
		}
	}
	if q.Get("sse") == "1" && len(behavior.SSE) == 0 {
		behavior.SSE = []string{
			`{"type":"recall","content":"chunk 0"}`,
			`{"type":"recall","content":"chunk 1"}`,
			`{"type":"recall","content":"chunk 2"}`,
			`{"type":"recall","content":"chunk 3"}`,
			`{"type":"recall","content":"chunk 4"}`,
		}
		behavior.SSEDelay = 150 * time.Millisecond
		behavior.JSON = nil
	}
	if v := q.Get("sse_delay"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= 0 {
			behavior.SSEDelay = d
		}
	}

	if behavior.Stall > 0 {
		if !sleepInterruptible(r.Context(), behavior.Stall) {
			m.markDisconnected(rec)
			return
		}
	}

	status := behavior.Status
	if status == 0 {
		status = http.StatusOK
	}
	for k, v := range behavior.Headers {
		w.Header().Set(k, v)
	}

	switch {
	case len(behavior.SSE) > 0:
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(status)
		flusher, ok := w.(http.Flusher)
		delay := behavior.SSEDelay
		if behavior.SSETotalDuration > 0 && len(behavior.SSE) > 1 {
			delay = behavior.SSETotalDuration / time.Duration(len(behavior.SSE)-1)
		}
		for _, chunk := range behavior.SSE {
			if _, err := fmt.Fprintf(w, "data: %s\n\n", chunk); err != nil {
				m.markDisconnected(rec)
				return
			}
			if ok {
				flusher.Flush()
			}
			if delay > 0 {
				if !sleepInterruptible(r.Context(), delay) {
					m.markDisconnected(rec)
					return
				}
			}
		}
		if !containsDone(behavior.SSE) {
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
			if ok {
				flusher.Flush()
			}
		}
	case len(behavior.Chunked) > 0:
		// Many small writes + flushes make net/http fall back to chunked
		// transfer encoding when no Content-Length is set.
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(status)
		flusher, ok := w.(http.Flusher)
		for _, part := range behavior.Chunked {
			if _, err := io.WriteString(w, part); err != nil {
				m.markDisconnected(rec)
				return
			}
			if ok {
				flusher.Flush()
			}
			if behavior.ChunkDelay > 0 {
				if !sleepInterruptible(r.Context(), behavior.ChunkDelay) {
					m.markDisconnected(rec)
					return
				}
			}
		}
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		switch {
		case behavior.JSON != nil:
			_ = json.NewEncoder(w).Encode(behavior.JSON)
		case behavior.Raw != nil:
			_, _ = w.Write(behavior.Raw)
		}
	}
}

// handleInspect serves GET /_inspect?n=<count>, returning the last n recorded
// requests (oldest first) as JSON.
func (m *MockHindsight) handleInspect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	n := 10
	if v := r.URL.Query().Get("n"); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed < 0 {
			http.Error(w, "invalid n", http.StatusBadRequest)
			return
		}
		n = parsed
	}
	m.mu.Lock()
	total := len(m.recorded)
	if n <= 0 || n > total {
		n = total
	}
	start := total - n
	out := make([]inspectRecord, 0, n)
	for _, rec := range m.recorded[start:] {
		out = append(out, inspectRecord{
			Method:           rec.Method,
			Path:             rec.Path,
			Headers:          rec.Header,
			Body:             string(rec.Body),
			ContentLength:    rec.ContentLength,
			TransferEncoding: rec.TransferEncoding,
			UserIDCount:      rec.UserIDCount,
			DuplicateUserID:  rec.DuplicateUserID,
			Disconnected:     rec.Disconnected,
			ReadError:        rec.ReadError,
			ReceivedAt:       rec.ReceivedAt,
		})
	}
	m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"requests": out})
}

func containsDone(chunks []string) bool {
	for _, c := range chunks {
		if strings.Contains(c, "[DONE]") {
			return true
		}
	}
	return false
}

// markDisconnected flags the recorded request as having observed a client
// disconnect (or upstream abort).
func (m *MockHindsight) markDisconnected(rec *RecordedRequest) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec.Disconnected = true
}

// sleepInterruptible sleeps for d, returning false if ctx is cancelled or
// the deadline expires first.
func sleepInterruptible(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// DefaultSSEChunks returns a small SSE body used by SSEBehavior.
func DefaultSSEChunks() []string {
	return []string{
		`{"type":"recall","content":"chunk 0"}`,
		`{"type":"recall","content":"chunk 1"}`,
		`[DONE]`,
	}
}

// SSEBehavior is a shortcut for a streaming text/event-stream response using
// the provided chunks (DefaultSSEChunks if nil).
func SSEBehavior(chunks []string) ResponseBehavior {
	if chunks == nil {
		chunks = DefaultSSEChunks()
	}
	return ResponseBehavior{SSE: chunks}
}
