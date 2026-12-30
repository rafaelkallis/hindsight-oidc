package server_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/rafaelkallis/hindsight-oidc/internal/config"
	"github.com/rafaelkallis/hindsight-oidc/internal/testutil"
)

type nfrResult struct {
	kind   int
	status int
	body   string
	err    error
}

func nfrDo(ctx context.Context, client *http.Client, url, method, token string, hdr http.Header) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return 0, "", err
	}
	for k, vv := range hdr {
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(raw), nil
}

// TC-NFR-02: concurrency and race-safety under mixed load plus reload churn.
func TestTCNFR02ConcurrencyAndReloadChurn(t *testing.T) {
	h := newReadyHarness(t, nil)
	readTok := h.readToken()
	noScope := h.noScopeToken()
	otherKey := testutil.MustNewRSAKeyPair()
	badSigTok, err := testutil.MintToken(testutil.TokenOptions{
		Key: otherKey, Issuer: h.issuer, Audience: []string{h.audience}, Subject: defaultSubject,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Config B differs in reloadable fields only (extra route, extra blocked
	// prefix, extra strip prefix); every config snapshot is individually valid.
	routesB := appendDefaultRoutes(config.Route{
		Methods: []string{http.MethodGet},
		Path:    "/v1/default/banks/{bank_id}/churn-probe",
		Scope:   "memory:read",
	})
	cfgA := h.configYAML
	cfgB := strings.Replace(cfgA, "authorization: {}", yamlAuthorizationWithRoutes(routesB), 1)
	cfgB = replaceLine(cfgB, `strip_prefixes: ["x-hindsight-"]`, `strip_prefixes: ["x-hindsight-", "x-churn-"]`)
	cfgB = replaceLine(cfgB, `    - "/openapi.json"`, "    - \"/openapi.json\"\n    - \"/v1/churn-blocked\"")

	start := make(chan struct{})
	stopReload := make(chan struct{})
	var reloadWG sync.WaitGroup
	reloadWG.Add(1)
	go func() {
		defer reloadWG.Done()
		<-start
		useB := false
		for {
			select {
			case <-stopReload:
				return
			default:
			}
			cfg := cfgA
			if useB {
				cfg = cfgB
			}
			useB = !useB
			h.reloadMu.Lock()
			werr := os.WriteFile(h.cfgPath, []byte(cfg), 0o600)
			h.reloadMu.Unlock()
			if werr != nil {
				return
			}
			select {
			case h.reloadSink <- syscall.SIGHUP:
			case <-time.After(100 * time.Millisecond):
			}
			select {
			case <-stopReload:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()

	// Worker mix: 50 valid, 30 insufficient scope, 30 invalid signature,
	// 25 streaming, 15 churn-route probes, 15 churn-blocked probes = 165.
	type worker struct {
		kind   int
		method string
		path   string
		token  string
		header http.Header
	}
	workers := make([]worker, 0, 165)
	for i := 0; i < 50; i++ {
		workers = append(workers, worker{0, http.MethodGet, graphPath, readTok,
			headerMap("X-Hindsight-User-Id", "spoofed", "X-Hindsight-Extra", "drop-me", "X-Churn-Strip", "v")})
	}
	for i := 0; i < 30; i++ {
		workers = append(workers, worker{1, http.MethodGet, graphPath, noScope, nil})
	}
	for i := 0; i < 30; i++ {
		workers = append(workers, worker{2, http.MethodGet, graphPath, badSigTok, nil})
	}
	for i := 0; i < 25; i++ {
		workers = append(workers, worker{3, http.MethodPost, recallPath + "?sse=1&sse_delay=3ms", readTok, nil})
	}
	for i := 0; i < 15; i++ {
		workers = append(workers, worker{4, http.MethodGet, "/v1/default/banks/user:u1/churn-probe", readTok, nil})
	}
	for i := 0; i < 15; i++ {
		workers = append(workers, worker{5, http.MethodGet, "/v1/churn-blocked/foo", readTok, nil})
	}

	results := make(chan nfrResult, len(workers))
	var wg sync.WaitGroup
	for _, w := range workers {
		wg.Add(1)
		go func(w worker) {
			defer wg.Done()
			<-start
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			status, body, err := nfrDo(ctx, h.client, h.httpSrv.URL+w.path, w.method, w.token, w.header)
			results <- nfrResult{kind: w.kind, status: status, body: body, err: err}
		}(w)
	}
	close(start)
	wg.Wait()
	close(stopReload)
	reloadWG.Wait()
	close(results)

	// Validate per-kind expectations: no 5xx, no transport errors, no panics.
	for res := range results {
		if res.err != nil {
			t.Errorf("kind %d transport error: %v", res.kind, res.err)
			continue
		}
		switch res.kind {
		case 0:
			if res.status != http.StatusOK || !strings.Contains(res.body, `"status":"ok"`) {
				t.Errorf("valid request = %d %q, want 200 ok", res.status, res.body)
			}
		case 1:
			if res.status != http.StatusForbidden || mustJSONFieldNoT(res.body, "error") != "insufficient_scope" {
				t.Errorf("invalid-scope request = %d %q, want 403 insufficient_scope", res.status, res.body)
			}
		case 2:
			if res.status != http.StatusUnauthorized || mustJSONFieldNoT(res.body, "error") != "invalid_signature" {
				t.Errorf("invalid-signature request = %d %q, want 401 invalid_signature", res.status, res.body)
			}
		case 3:
			if res.status != http.StatusOK ||
				!strings.Contains(res.body, "chunk 0") ||
				!strings.Contains(res.body, "chunk 4") ||
				!strings.Contains(res.body, "data: [DONE]") {
				t.Errorf("streaming request = %d %q, want full SSE stream", res.status, res.body)
			}
		case 4:
			switch res.status {
			case http.StatusOK:
				// Config B snapshot: added route matched.
			case http.StatusForbidden:
				// Config A snapshot: default-deny route_not_allowed.
				if got := mustJSONFieldNoT(res.body, "error"); got != "route_not_allowed" {
					t.Errorf("churn-probe 403 error = %v, want route_not_allowed", got)
				}
			default:
				t.Errorf("churn-probe status = %d %q", res.status, res.body)
			}
		case 5:
			if res.status != http.StatusForbidden {
				t.Errorf("churn-blocked status = %d %q, want 403", res.status, res.body)
				continue
			}
			got := mustJSONFieldNoT(res.body, "error")
			if got != "path_blocked" && got != "route_not_allowed" {
				t.Errorf("churn-blocked error = %v, want path_blocked or route_not_allowed", got)
			}
		default:
			t.Errorf("unexpected worker kind %d", res.kind)
		}
		if res.status >= 500 {
			t.Errorf("kind %d returned 5xx: %d %q", res.kind, res.status, res.body)
		}
	}

	// At least one reload occurred; no reload failed or panicked.
	waitForLogMsgCount(t, h, "configuration reloaded", 1, 3*time.Second)
	if n := logMsgCount(h, "configuration reload failed; keeping previous config"); n != 0 {
		t.Errorf("%d reload failures occurred during churn", n)
	}
	if strings.Contains(h.logs.String(), "panic") {
		t.Errorf("logs contain panic:\n%s", h.logs.String())
	}

	// Every upstream record saw exactly one injected user id, the service API
	// key, and no client x-hindsight-* or x-churn-* headers — regardless of
	// which config snapshot was active.
	for i, rec := range h.hindsight.Recorded() {
		if rec.UserIDCount != 1 || rec.DuplicateUserID {
			t.Errorf("record %d user id count = %d (dup=%v), want exactly 1", i, rec.UserIDCount, rec.DuplicateUserID)
		}
		assertHeaderValuesNoT(t, rec, "X-User-Id", defaultSubject)
		assertHeaderValuesNoT(t, rec, "Authorization", "Bearer "+testServiceKey)
		for name := range rec.Header {
			lower := strings.ToLower(name)
			if strings.HasPrefix(lower, "x-hindsight-") {
				t.Errorf("record %d leaked header %s upstream", i, name)
			}
		}
	}
}

func mustJSONFieldNoT(body, key string) any {
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		return nil
	}
	return m[key]
}

func assertHeaderValuesNoT(t *testing.T, rec testutil.RecordedRequest, name string, want string) {
	t.Helper()
	got := rec.HeaderValues(name)
	if len(got) != 1 || got[0] != want {
		t.Errorf("upstream header %s = %v, want [%q]", name, got, want)
	}
}

func countFDs() (int, bool) {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0, false
	}
	return len(entries), true
}

// TC-NFR-03: resource hygiene under churn (200 sequential SSE streams with
// mid-stream client disconnects).
func TestTCNFR03ResourceHygieneUnderChurn(t *testing.T) {
	h := newReadyHarness(t, nil)
	readTok := h.readToken()

	streamOnce := func() error {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			h.httpSrv.URL+recallPath+"?sse=1&sse_delay=5ms", nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+readTok)
		resp, err := h.client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		br := bufio.NewReader(resp.Body)
		line, err := br.ReadString('\n')
		if err != nil {
			return fmt.Errorf("read first SSE line: %w", err)
		}
		if !strings.HasPrefix(line, "data: ") {
			return fmt.Errorf("unexpected first SSE line %q", line)
		}
		cancel() // disconnect mid-stream while the mock is between chunks
		return nil
	}

	// Warm up connection pools, goroutines, and the mock's tracking state.
	const warmup = 3
	h.hindsight.Reset()
	for i := 0; i < warmup; i++ {
		if err := streamOnce(); err != nil {
			t.Fatalf("warmup stream %d: %v", i, err)
		}
	}
	waitUntil(t, 3*time.Second, func() bool {
		return h.hindsight.DisconnectedCount() >= warmup
	}, "warmup streams did not observe upstream disconnect")
	time.Sleep(200 * time.Millisecond)
	runtime.GC()
	baselineG := runtime.NumGoroutine()
	baselineFD, hasFD := countFDs()
	var beforeMem runtime.MemStats
	runtime.ReadMemStats(&beforeMem)

	const streams = 200
	for i := 0; i < streams; i++ {
		if err := streamOnce(); err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
	}
	waitUntil(t, 10*time.Second, func() bool {
		return h.hindsight.DisconnectedCount() >= warmup+streams
	}, "client disconnects were not observed by upstream mock")
	waitUntil(t, 3*time.Second, func() bool {
		return metricValue(h.scrapeMetrics(t), "hindsight_oidc_active_streams", nil) == 0
	}, "active_streams did not return to 0")

	// Goroutines, FDs, and heap return to a bounded baseline once requests
	// drain (allow async runtime cache goroutines / transient FDs).
	deadline := time.Now().Add(5 * time.Second)
	stable := 0
	var lastG, lastFD int
	for {
		runtime.GC()
		lastG = runtime.NumGoroutine()
		fdOK := true
		lastFD, fdOK = countFDs()
		if !hasFD {
			fdOK = true
		}
		okG := lastG <= baselineG+25
		okFD := !hasFD || !fdOK || lastFD <= baselineFD+15
		if okG && okFD {
			stable++
			if stable >= 3 {
				break
			}
		} else {
			stable = 0
		}
		if time.Now().After(deadline) {
			t.Fatalf("resources did not settle: goroutines=%d (baseline %d), fds=%d (baseline %d)",
				lastG, baselineG, lastFD, baselineFD)
		}
		time.Sleep(50 * time.Millisecond)
	}

	runtime.GC()
	runtime.GC()
	var afterMem runtime.MemStats
	runtime.ReadMemStats(&afterMem)
	const memSlack = 16 << 20
	if afterMem.HeapAlloc > beforeMem.HeapAlloc+memSlack {
		t.Errorf("heap grew beyond budget: before=%d after=%d slack=%d",
			beforeMem.HeapAlloc, afterMem.HeapAlloc, memSlack)
	}
}
