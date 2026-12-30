package server

import (
	"net/http"
	"time"

	"github.com/rafaelkallis/hindsight-oidc/internal/obs"
)

// statusWriter is the server pipeline's status/byte-capturing
// ResponseWriter. All writes happen on the single handler goroutine and the
// fields are read only after the handler returns, so no extra synchronization
// is needed.
//
// It also guarantees the trace header is echoed exactly once: when a trace id
// was resolved, Header().Set(traceHeader, traceID) is applied immediately
// before the response headers are frozen by the first WriteHeader, overriding
// any conflicting upstream value.
type statusWriter struct {
	http.ResponseWriter
	wrote       bool
	status      int
	bytes       int64
	traceHeader string
	traceID     string
}

func (w *statusWriter) Header() http.Header { return w.ResponseWriter.Header() }

func (w *statusWriter) WriteHeader(code int) {
	if !w.wrote {
		w.wrote = true
		w.status = code
		if w.traceID != "" && w.traceHeader != "" {
			w.ResponseWriter.Header().Set(w.traceHeader, w.traceID)
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

// Flush forwards to the underlying flusher so SSE implementations that flush
// per event keep working through the access-log wrapper.
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// pipelineState carries per-request access-log context through the pipeline.
// It is filled in progressively and turned into an obs.AccessEntry after the
// handler returns. No field ever carries a token, key, header map, query
// string, or body.
type pipelineState struct {
	traceID        string
	userID         string
	route          string
	requiredScope  string
	reason         string
	upstreamStatus int
	bytesIn        int64
}

// setTraceID records the resolved trace id for the access entry (a
// header-safe token, never a credential).
func (st *pipelineState) setTraceID(traceID string) {
	st.traceID = traceID
}

// reject records the first rejection reason for the access entry.
func (st *pipelineState) reject(reason string) {
	if st.reason == "" {
		st.reason = reason
	}
}

// accessEntry builds the obs.AccessEntry for the completed request.
func (st *pipelineState) accessEntry(r *http.Request, sw *statusWriter, start time.Time) obs.AccessEntry {
	status := sw.status
	if status == 0 {
		status = http.StatusOK
	}
	route := st.route
	if route == "" {
		route = obs.RouteUnknown
	}
	return obs.AccessEntry{
		TraceID:        st.traceID,
		UserID:         st.userID,
		Method:         r.Method,
		Path:           r.URL.Path,
		Route:          route,
		RequiredScope:  st.requiredScope,
		Status:         status,
		UpstreamStatus: st.upstreamStatus,
		Latency:        time.Since(start),
		BytesIn:        st.bytesIn,
		BytesOut:       sw.bytes,
		Reason:         st.reason,
	}
}
