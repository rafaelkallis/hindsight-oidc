// Command mockhindsight is a standalone Hindsight API stand-in for the e2e
// compose environment (plain net/http, stdlib only — the in-process httptest
// twin lives in internal/testutil). It records every forwarded request
// (method, path+query, headers, body, framing, x-user-id multiplicity) into
// an in-memory ring and serves trivial JSON, forced statuses, or SSE streams.
//
// Endpoints:
//
//	<any /v1 path>                 instant JSON {"status":"ok"} (recorded)
//	<path>?sse=1[&sse_delay=150ms]  SSE stream, one frame per delay (recorded)
//	<path>?mock_status=500         force upstream response status (recorded)
//	GET  /_inspect?n=10            last n recorded requests as JSON
//	POST /_reset                   clear the recording ring
//	GET  /_health                  liveness
//	-probe                         loopback health probe (distroless healthcheck)
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const ringSize = 256

type recorded struct {
	Method           string      `json:"method"`
	Path             string      `json:"path"`
	Header           http.Header `json:"headers"`
	Body             string      `json:"body"`
	ContentLength    int64       `json:"content_length"`
	TransferEncoding []string    `json:"transfer_encoding"`
	UserIDCount      int         `json:"user_id_count"`
	DuplicateUserID  bool        `json:"duplicate_user_id"`
	Disconnected     bool        `json:"disconnected"`
	ReadError        string      `json:"read_error"`
	ReceivedAt       time.Time   `json:"received_at"`
}

type recorder struct {
	mu   sync.Mutex
	ring []*recorded
	next int
	size int
}

func (r *recorder) add(rec *recorded) *recorded {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.size < ringSize {
		r.ring = append(r.ring, rec)
		r.size++
		return rec
	}
	r.ring[r.next] = rec
	r.next = (r.next + 1) % ringSize
	return rec
}

func (r *recorder) markDisconnected(rec *recorded) {
	r.mu.Lock()
	rec.Disconnected = true
	r.mu.Unlock()
}

// last returns the last n recorded requests, oldest first, as copies taken
// under the recorder lock.
func (r *recorder) last(n int) []recorded {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n <= 0 || n > r.size {
		n = r.size
	}
	out := make([]recorded, 0, n)
	start := (r.next - n + len(r.ring)) % len(r.ring)
	for i := 0; i < n; i++ {
		rec := r.ring[(start+i)%len(r.ring)]
		out = append(out, *rec)
	}
	return out
}

func (r *recorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ring = nil
	r.next = 0
	r.size = 0
}

func main() {
	addr := envOr("MOCKHINDSIGHT_ADDR", ":9092")

	// Distroless has no shell, so the compose healthcheck runs this binary
	// with -probe as the check itself. It performs an in-process loopback
	// request against /_health on addr and exits 0/1 accordingly.
	for _, a := range os.Args[1:] {
		if a == "-probe" {
			os.Exit(probeHealth(addr))
		}
	}

	rec := &recorder{}
	mux := http.NewServeMux()
	mux.HandleFunc("/_inspect", inspect(rec))
	mux.HandleFunc("/_reset", reset(rec))
	mux.HandleFunc("/_health", health)
	mux.HandleFunc("/", upstream(rec))

	log.Printf("mockhindsight listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatalf("mockhindsight: %v", err)
	}
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func probeHealth(addr string) int {
	host := strings.TrimPrefix(addr, ":")
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[i+1:]
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + host + "/_health")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mockhindsight probe: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "mockhindsight probe: status %d\n", resp.StatusCode)
		return 1
	}
	return 0
}

func health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func reset(rec *recorder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		rec.reset()
		w.WriteHeader(http.StatusNoContent)
	}
}

func inspect(rec *recorder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n := 10
		if v := r.URL.Query().Get("n"); v != "" {
			parsed, err := strconv.Atoi(v)
			if err != nil || parsed < 0 {
				http.Error(w, "invalid n", http.StatusBadRequest)
				return
			}
			n = parsed
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"requests": rec.last(n)})
	}
}

func upstream(rec *recorder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, readErr := io.ReadAll(r.Body)
		userIDCount := len(r.Header.Values("X-User-Id"))
		entry := &recorded{
			Method:           r.Method,
			Path:             r.URL.RequestURI(),
			Header:           r.Header.Clone(),
			Body:             string(body),
			ContentLength:    r.ContentLength,
			TransferEncoding: append([]string(nil), r.TransferEncoding...),
			UserIDCount:      userIDCount,
			DuplicateUserID:  userIDCount > 1,
			ReceivedAt:       time.Now(),
		}
		if readErr != nil {
			entry.ReadError = readErr.Error()
		}
		rec.add(entry)

		// Mirror Hindsight's rule: more than one x-user-id is rejected.
		if entry.DuplicateUserID {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"duplicate header: x-user-id"}`))
			return
		}

		q := r.URL.Query()
		status := http.StatusOK
		if v := q.Get("mock_status"); v != "" {
			if code, err := strconv.Atoi(v); err == nil && code >= 100 && code <= 599 {
				status = code
			}
		}

		if q.Get("sse") == "1" {
			delay := 150 * time.Millisecond
			if v := q.Get("sse_delay"); v != "" {
				if d, err := time.ParseDuration(v); err == nil && d >= 0 {
					delay = d
				}
			}
			serveSSE(w, r, rec, entry, status, delay)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status >= 400 {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "error", "mock_status": status})
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}
}

// serveSSE writes five frames, flushing each one so clients observe
// incremental delivery, then the [DONE] sentinel. Client disconnects interrupt
// the inter-frame sleep and mark the recorded request as disconnected.
func serveSSE(w http.ResponseWriter, r *http.Request, rec *recorder, entry *recorded, status int, delay time.Duration) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(status)
	for i := 0; i < 5; i++ {
		if _, err := fmt.Fprintf(w, "data: {\"type\":\"recall\",\"content\":\"chunk %d\"}\n\n", i); err != nil {
			rec.markDisconnected(entry)
			return
		}
		if ok {
			flusher.Flush()
		}
		if !sleepInterruptible(r.Context(), delay) {
			rec.markDisconnected(entry)
			return
		}
	}
	if _, err := fmt.Fprint(w, "data: [DONE]\n\n"); err != nil {
		rec.markDisconnected(entry)
		return
	}
	if ok {
		flusher.Flush()
	}
}

func sleepInterruptible(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
