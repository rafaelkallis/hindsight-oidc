package obs

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// sseContentType is the response Content-Type that marks a response as an
// event stream for the active_streams gauge.
const sseContentType = "text/event-stream"

// requestMeta is a request-scoped scratchpad the pipeline fills in so the
// middleware can label the request with the matched route pattern (or the
// blocked/denied/unknown sentinel) without ever using the concrete path.
type requestMeta struct {
	PathTemplate string
}

type metaKey struct{}

// SetPathTemplate records the route label for the request currently in
// flight. It is a no-op when the request is not wrapped by Middleware.
func SetPathTemplate(r *http.Request, template string) {
	if m, ok := r.Context().Value(metaKey{}).(*requestMeta); ok && m != nil {
		m.PathTemplate = template
	}
}

// Middleware wraps the whole request pipeline. It counts every request in
// hindsight_oidc_requests_total{method,path_template,status}, observes the
// latency in hindsight_oidc_upstream_latency_seconds{status}, and tracks
// hindsight_oidc_active_streams for SSE responses (Content-Type
// text/event-stream), decrementing the gauge when ServeHTTP returns.
//
// path_template is the matched route pattern or blocked/denied/unknown —
// concrete paths, bank IDs and user IDs are never used as label values
// (bounded cardinality, FR-6.2).
func (o *Obs) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		meta := &requestMeta{PathTemplate: RouteUnknown}
		r = r.WithContext(context.WithValue(r.Context(), metaKey{}, meta))
		tw := &trackingResponseWriter{ResponseWriter: w, onStream: o.streams.Inc}

		next.ServeHTTP(tw, r)

		status := strconv.Itoa(tw.status)
		template := meta.PathTemplate
		if template == "" {
			template = RouteUnknown
		}
		o.requests.WithLabelValues(r.Method, template, status).Inc()
		o.upstreamLat.WithLabelValues(status).Observe(time.Since(start).Seconds())
		if tw.streaming {
			o.streams.Dec()
		}
	})
}

// trackingResponseWriter records the status code and whether the response
// turned out to be an SSE stream, incrementing the active_streams gauge (via
// onStream) the moment the response is identified as streaming. All writes
// happen on the single handler goroutine; the middleware reads the fields
// only after ServeHTTP has returned.
type trackingResponseWriter struct {
	http.ResponseWriter
	onStream  func()
	wrote     bool
	status    int
	streaming bool
}

func (w *trackingResponseWriter) Header() http.Header { return w.ResponseWriter.Header() }

func (w *trackingResponseWriter) WriteHeader(code int) {
	if !w.wrote {
		w.wrote = true
		w.status = code
		if isSSE(w.Header()) {
			w.streaming = true
			w.onStream()
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *trackingResponseWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// Flush forwards to the underlying flusher so SSE implementations that
// flush per event keep working through the middleware.
func (w *trackingResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// isSSE reports whether the current response headers mark an event stream.
func isSSE(h http.Header) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(h.Get("Content-Type"))), sseContentType)
}
