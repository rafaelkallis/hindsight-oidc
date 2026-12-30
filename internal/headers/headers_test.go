package headers_test

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/rafaelkallis/hindsight-oidc/internal/headers"
)

const testAPIKey = "sk-test-service-key"

func defaultProcessor() *headers.Processor {
	return headers.New(headers.DefaultOptions(), testAPIKey, nil)
}

// TestStripPhaseRemovesAllVariants covers TC-HDR-02 and TC-HDR-03 at the unit
// level: canonical/mixed-case/non-canonical spellings of the user-id header
// and every configured strip prefix are deleted, while benign headers stay.
func TestStripPhaseRemovesAllVariants(t *testing.T) {
	p := defaultProcessor()
	r := &http.Request{Header: http.Header{
		"X-User-Id":           {"a", "b"},
		"X-USER-ID":           {"c"},
		"x-user-id":           {"d"},
		"X-Hindsight-Api-Key": {"fake"},
		"x-hindsight-user-id": {"fake"},
		"X-Hindsight-Foo":     {"bar"},
		"X-HINDSIGHT-Tenant":  {"other"},
		"Content-Type":        {"application/json"},
		"Accept":              {"application/json"},
		"X-Client-Version":    {"2"},
	}}
	p.StripPhase(r)

	for key := range r.Header {
		lower := strings.ToLower(key)
		if lower == "x-user-id" {
			t.Errorf("user-id header %q survived strip", key)
		}
		if strings.HasPrefix(lower, "x-hindsight-") {
			t.Errorf("strip-prefixed header %q survived strip", key)
		}
	}
	if got := r.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want preserved", got)
	}
	if got := r.Header.Get("Accept"); got != "application/json" {
		t.Errorf("Accept = %q, want preserved", got)
	}
	if got := r.Header.Get("X-Client-Version"); got != "2" {
		t.Errorf("X-Client-Version = %q, want preserved", got)
	}
}

func TestStripPhaseCustomPrefixAndUserHeader(t *testing.T) {
	p := headers.New(headers.Options{
		UserIDHeader:  "x-memory-user",
		StripPrefixes: []string{"x-zeta-", "X-Custom-"},
	}, testAPIKey, nil)
	r := &http.Request{Header: http.Header{
		"X-Memory-User":   {"spoof"},
		"X-ZETA-Secret":   {"a"},
		"x-custom-Header": {"b"},
		"X-Custom":        {"not-a-prefix-match-without-dash"},
		"X-User-Id":       {"ordinary-now"},
		"X-Something":     {"keep"},
	}}
	p.StripPhase(r)
	for _, gone := range []string{"X-Memory-User", "X-ZETA-Secret", "x-custom-Header"} {
		if _, ok := r.Header[gone]; ok {
			t.Errorf("header %q should have been stripped", gone)
		}
	}
	if r.Header.Get("X-Custom") != "not-a-prefix-match-without-dash" {
		t.Error("X-Custom should not match prefix x-custom- without the dash")
	}
	// With a custom user-id header configured, x-user-id is not the trusted
	// header and is treated as an ordinary header (TC-HDR-08: old names are
	// not specially trusted).
	if got := r.Header.Get("X-User-Id"); got != "ordinary-now" {
		t.Errorf("X-User-Id = %q, want ordinary (untrusted) value left alone", got)
	}
	if got := r.Header.Get("X-Something"); got != "keep" {
		t.Errorf("X-Something = %q, want keep", got)
	}
}

func TestStripPhaseNoHeadersIsNoop(t *testing.T) {
	p := defaultProcessor()
	r := &http.Request{Header: http.Header{"Accept": {"*/*"}}}
	p.StripPhase(r)
	if len(r.Header) != 1 {
		t.Fatalf("expected header map unchanged, got %v", r.Header)
	}
}

// TestInjectPhaseSetsSingleValues covers TC-HDR-01/04/02: Authorization is
// overwritten (never appended) and the user-id header is set exactly once.
func TestInjectPhaseSetsSingleValues(t *testing.T) {
	p := defaultProcessor()
	h := http.Header{}
	h.Set("Authorization", "Bearer client-jwt-token")
	h.Add("X-User-Id", "spoof")
	h.Add("X-User-Id", "spoof2")
	h.Set("X-Other", "keep")

	p.InjectPhase(h, "user-123")

	if vals := h.Values("Authorization"); len(vals) != 1 || vals[0] != "Bearer "+testAPIKey {
		t.Errorf("Authorization = %v, want single Bearer service key", vals)
	}
	if vals := h.Values("X-User-Id"); len(vals) != 1 || vals[0] != "user-123" {
		t.Errorf("x-user-id = %v, want single [user-123]", vals)
	}
	if h.Get("X-Other") != "keep" {
		t.Errorf("X-Other = %q, want keep", h.Get("X-Other"))
	}
}

func TestInjectPhaseCustomHeaderName(t *testing.T) {
	p := headers.New(headers.Options{UserIDHeader: "x-memory-user"}, testAPIKey, nil)
	h := http.Header{}
	p.InjectPhase(h, "sub-1")
	if vals := h.Values("X-Memory-User"); len(vals) != 1 || vals[0] != "sub-1" {
		t.Errorf("x-memory-user = %v, want [sub-1]", vals)
	}
	if _, ok := h["X-User-Id"]; ok {
		t.Error("default x-user-id must not be injected when a custom header is configured")
	}
}

// TestResolveTraceID covers TC-HDR-05 and TC-HDR-06.
func TestResolveTraceID(t *testing.T) {
	p := defaultProcessor()
	uuidRe := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

	cases := []struct {
		name   string
		header http.Header
		want   string
		isUUID bool
	}{
		{
			"case A x-trace-id preserved",
			http.Header{"X-Trace-Id": {"trace-abc-123"}},
			"trace-abc-123",
			false,
		},
		{
			"case B x-request-id fallback",
			http.Header{"X-Request-Id": {"req-77"}},
			"req-77",
			false,
		},
		{
			"case C traceparent extraction",
			http.Header{"Traceparent": {"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}},
			"4bf92f3577b34da6a3ce929d0e0e4736",
			false,
		},
		{
			"case D invalid x-trace-id skipped, x-request-id used",
			http.Header{"X-Trace-Id": {"bad trace\n"}, "X-Request-Id": {"req-77"}},
			"req-77",
			false,
		},
		{
			"long x-trace-id (>128) skipped",
			http.Header{"X-Trace-Id": {strings.Repeat("a", 129)}, "X-Request-Id": {"req-78"}},
			"req-78",
			false,
		},
		{
			"exactly 128 bytes accepted",
			http.Header{"X-Trace-Id": {strings.Repeat("a", 128)}},
			strings.Repeat("a", 128),
			false,
		},
		{
			"traceparent all-zero trace id rejected",
			http.Header{
				"Traceparent":  {"00-00000000000000000000000000000000-00f067aa0ba902b7-01"},
				"X-Request-Id": {"req-79"},
			},
			"req-79",
			false,
		},
		{
			"traceparent forbidden version fe rejected",
			http.Header{
				"Traceparent":  {"fe-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
				"X-Request-Id": {"req-80"},
			},
			"req-80",
			false,
		},
		{
			"traceparent malformed rejected",
			http.Header{
				"Traceparent": {"garbage"},
				"X-Trace-Id":  {"trace-ok"},
			},
			"trace-ok",
			false,
		},
		{
			"x-trace-id precedence over x-request-id",
			http.Header{
				"X-Trace-Id":   {"trace-primary"},
				"X-Request-Id": {"req-secondary"},
			},
			"trace-primary",
			false,
		},
		{
			"control character rejected",
			http.Header{
				"X-Trace-Id":   {"abc\x01def"},
				"X-Request-Id": {"req-81"},
			},
			"req-81",
			false,
		},
		{
			"absent generates UUIDv4",
			http.Header{},
			"",
			true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := p.ResolveTraceID(tc.header)
			if tc.isUUID {
				if !uuidRe.MatchString(got) {
					t.Fatalf("generated trace id %q is not a UUIDv4", got)
				}
				return
			}
			if got != tc.want {
				t.Fatalf("ResolveTraceID = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestResolveTraceIDGeneratesDistinctUUIDs(t *testing.T) {
	p := defaultProcessor()
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		id := p.ResolveTraceID(http.Header{})
		if seen[id] {
			t.Fatalf("duplicate generated trace id %q", id)
		}
		seen[id] = true
	}
}

func TestResolveTraceIDCustomIncomingHeaders(t *testing.T) {
	p := headers.New(headers.Options{
		TraceIDIncomingHeaders: []string{"x-request-id"},
	}, testAPIKey, nil)
	// x-trace-id is no longer in the incoming list, so it is ignored.
	got := p.ResolveTraceID(http.Header{
		"X-Trace-Id":   {"trace-ignored"},
		"X-Request-Id": {"req-used"},
	})
	if got != "req-used" {
		t.Fatalf("ResolveTraceID = %q, want req-used", got)
	}
}

// TestResponsePhase covers TC-HDR-09: the trace header is set exactly once.
func TestResponsePhase(t *testing.T) {
	p := defaultProcessor()
	h := http.Header{}
	h.Set("x-trace-id", "upstream-spoof")
	h.Add("x-trace-id", "upstream-spoof-2")
	p.ResponsePhase(h, "trace-final")
	if vals := h.Values("X-Trace-Id"); len(vals) != 1 || vals[0] != "trace-final" {
		t.Fatalf("x-trace-id = %v, want single [trace-final]", vals)
	}
}

func TestDefaultOptions(t *testing.T) {
	opts := headers.DefaultOptions()
	if opts.UserIDHeader != "x-user-id" || opts.TraceIDHeader != "x-trace-id" {
		t.Fatalf("unexpected defaults: %+v", opts)
	}
	if len(opts.StripPrefixes) != 1 || opts.StripPrefixes[0] != "x-hindsight-" {
		t.Fatalf("strip prefixes = %v", opts.StripPrefixes)
	}
	if len(opts.TraceIDIncomingHeaders) != 3 {
		t.Fatalf("incoming trace headers = %v", opts.TraceIDIncomingHeaders)
	}
}

func TestNewFillsEmptyOptionDefaults(t *testing.T) {
	p := headers.New(headers.Options{}, testAPIKey, nil)
	if p.UserIDHeader() != "x-user-id" || p.TraceIDHeader() != "x-trace-id" {
		t.Fatalf("empty options should fall back to defaults, got user=%q trace=%q", p.UserIDHeader(), p.TraceIDHeader())
	}
}
