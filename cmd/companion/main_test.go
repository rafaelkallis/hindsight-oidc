package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/rafaelkallis/hindsight-oidc/internal/testutil"
)

const (
	mainTestServiceKey = "sk-main-test-service-key-SECRET"
	mainTestAudience   = "https://memory.int.logarithmus.ch"
	mainTestSubject    = "user-123"
	mainRecallPath     = "/v1/default/banks/default/memories/recall"
)

// isolateMainEnv removes HINDSIGHT_OIDC_* overrides for the duration of the
// test so host environment cannot leak into config.Load.
func isolateMainEnv(t *testing.T) {
	t.Helper()
	type savedVar struct {
		key string
		val string
	}
	var saved []savedVar
	for _, kv := range os.Environ() {
		key, val, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(key, "HINDSIGHT_OIDC_") {
			saved = append(saved, savedVar{key, val})
			_ = os.Unsetenv(key)
		}
	}
	t.Cleanup(func() {
		for _, sv := range saved {
			_ = os.Setenv(sv.key, sv.val)
		}
	})
}

func mainConfigYAML(issuer, jwksURL, baseURL, addr string) string {
	return fmt.Sprintf(`server:
  listen_addr: %q
  read_header_timeout: "5s"
  stream_response_timeout: "300s"
  shutdown_timeout: "2s"
  max_header_bytes: 32768
  max_request_body_bytes: 10485760
  allowed_methods: ["GET", "POST", "PUT", "PATCH", "DELETE"]

oidc:
  issuer_url: %q
  jwks_url: %q
  audiences: [%q]
  jwks_refresh_interval: "15m"
  jwks_min_refresh_cooldown: "10s"
  clock_skew: "30s"

hindsight:
  base_url: %q
  api_key_env: "HINDSIGHT_API_KEY"
  blocked_path_prefixes:
    - "/mcp"
    - "/ui"

authorization: {}

headers:
  user_id_header: "x-user-id"
  strip_prefixes: ["x-hindsight-"]
  trace_id_header: "x-trace-id"
  trace_id_incoming_headers: ["x-trace-id", "x-request-id", "traceparent"]

observability:
  log_level: "debug"
  metrics_path: "/metrics"
  healthz_path: "/healthz"
  readyz_path: "/readyz"
`, addr, issuer, jwksURL, mainTestAudience, baseURL)
}

func replaceMainLine(cfg, old, new string) string {
	if !strings.Contains(cfg, old) {
		panic("replaceMainLine: pattern not found: " + old)
	}
	return strings.Replace(cfg, old, new, 1)
}

type mainFixture struct {
	oidc      *testutil.MockOIDCServer
	hindsight *testutil.MockHindsight
	addr      string
	cfgPath   string
}

func newMainFixture(t *testing.T, mutate func(string) string) *mainFixture {
	t.Helper()
	isolateMainEnv(t)
	t.Setenv("HINDSIGHT_API_KEY", mainTestServiceKey)

	oidcMock := testutil.MustNewMockOIDCServer(nil)
	hindsight := testutil.NewMockHindsight()
	t.Cleanup(func() {
		hindsight.Close()
		oidcMock.Close()
	})

	addr := fmt.Sprintf("127.0.0.1:%d", testutil.MustFreePort())
	cfg := mainConfigYAML(oidcMock.URL(), oidcMock.JWKSURL(), hindsight.URL(), addr)
	if mutate != nil {
		cfg = mutate(cfg)
	}
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return &mainFixture{oidc: oidcMock, hindsight: hindsight, addr: addr, cfgPath: cfgPath}
}

func (f *mainFixture) mintToken(t *testing.T, subject string) string {
	t.Helper()
	tok, err := f.oidc.MintTokenFor("", testutil.TokenOptions{
		Issuer:   f.oidc.URL(),
		Audience: []string{mainTestAudience},
		Subject:  subject,
		Extra:    map[string]any{"scope": "openid memory:read"},
	})
	if err != nil {
		t.Fatalf("mint token: %v", err)
	}
	return tok
}

type runningCompanion struct {
	*mainFixture
	logs  *testutil.LogCapture
	errCh chan error
	done  chan struct{}
}

func startCompanion(t *testing.T, fx *mainFixture) *runningCompanion {
	t.Helper()
	rc := &runningCompanion{
		mainFixture: fx,
		logs:        testutil.NewLogCapture(),
		errCh:       make(chan error, 1),
		done:        make(chan struct{}),
	}
	go func() {
		err := run([]string{"-config", fx.cfgPath}, rc.logs, rc.logs)
		rc.errCh <- err
		close(rc.done)
	}()
	t.Cleanup(func() {
		select {
		case <-rc.done:
		default:
			_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
			select {
			case <-rc.done:
			case <-time.After(3 * time.Second):
			}
		}
	})
	waitMainReady(t, fx.addr)
	return rc
}

func (rc *runningCompanion) waitExit(t *testing.T, timeout time.Duration) error {
	t.Helper()
	select {
	case err := <-rc.errCh:
		return err
	case <-time.After(timeout):
		t.Fatalf("companion did not exit within %s", timeout)
		return nil
	}
}

func probeClient() *http.Client {
	return &http.Client{
		Timeout:   400 * time.Millisecond,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
}

func probeStatus(addr, path string) (int, error) {
	resp, err := probeClient().Get("http://" + addr + path)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

func waitMainReady(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var lastErr string
	for {
		status, err := probeStatus(addr, "/readyz")
		if err == nil && status == http.StatusOK {
			return
		}
		if err != nil {
			lastErr = err.Error()
		} else {
			lastErr = fmt.Sprintf("status %d", status)
		}
		if time.Now().After(deadline) {
			t.Fatalf("companion at %s did not become ready: %s", addr, lastErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitMainLog(t *testing.T, logs *testutil.LogCapture, msg string, timeout time.Duration) testutil.LogEntry {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		entries, err := logs.Entries()
		if err == nil {
			for _, e := range entries {
				if e["msg"] == msg {
					return e
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for log msg %q; logs:\n%s", msg, logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitListenerClosed(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if _, err := probeStatus(addr, "/healthz"); err != nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("listener at %s still accepting connections after shutdown", addr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TC-CONFIG-11 (in-process): CLI errors and idle SIGINT/SIGTERM graceful exit.
func TestTCMainConfig11CLIAndIdleSignals(t *testing.T) {
	t.Run("missing config file", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "does-not-exist.yaml")
		err := run([]string{"-config", missing}, io.Discard, io.Discard)
		if err == nil {
			t.Fatal("run with missing config file returned nil, want error")
		}
	})
	t.Run("unknown flag", func(t *testing.T) {
		err := run([]string{"-bogus-flag"}, io.Discard, io.Discard)
		if err == nil {
			t.Fatal("run with unknown flag returned nil, want error")
		}
	})
	t.Run("positional arguments", func(t *testing.T) {
		err := run([]string{"-config", "ignored.yaml", "extra-positional"}, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "positional") {
			t.Fatalf("run with positional args = %v, want positional argument error", err)
		}
	})

	for _, tc := range []struct {
		name string
		sig  syscall.Signal
	}{
		{"SIGINT", syscall.SIGINT},
		{"SIGTERM", syscall.SIGTERM},
	} {
		t.Run("idle "+tc.name, func(t *testing.T) {
			fx := newMainFixture(t, nil)
			rc := startCompanion(t, fx)

			startEntry := waitMainLog(t, rc.logs, "hindsight-oidc starting", 2*time.Second)
			ts, ok := startEntry["ts"].(string)
			if !ok || ts == "" {
				t.Errorf("startup log missing ts: %v", startEntry)
			}
			if addr, _ := startEntry["listen_addr"].(string); addr != fx.addr {
				t.Errorf("startup log listen_addr = %q, want %q", addr, fx.addr)
			}
			listenEntry := waitMainLog(t, rc.logs, "companion listening", 2*time.Second)
			if addr, _ := listenEntry["addr"].(string); addr != fx.addr {
				t.Errorf("listening log addr = %q, want %q", addr, fx.addr)
			}

			if err := syscall.Kill(os.Getpid(), tc.sig); err != nil {
				t.Fatalf("send %s: %v", tc.name, err)
			}
			if err := rc.waitExit(t, 3*time.Second); err != nil {
				t.Fatalf("run returned %v, want nil on %s", err, tc.name)
			}
			waitMainLog(t, rc.logs, "shutting down", 1*time.Second)
			waitListenerClosed(t, fx.addr, 1*time.Second)

			if _, err := rc.logs.Entries(); err != nil {
				t.Errorf("captured logs are not valid JSON-lines: %v", err)
			}
		})
	}
}

// TC-CONFIG-12: graceful shutdown drains active streams within
// shutdown_timeout and terminates at the deadline otherwise.
func TestTCMainConfig12GracefulShutdownDrainsStreams(t *testing.T) {
	t.Run("stream completes within shutdown timeout", func(t *testing.T) {
		fx := newMainFixture(t, func(cfg string) string {
			return replaceMainLine(cfg, `shutdown_timeout: "2s"`, `shutdown_timeout: "2s"`)
		})
		chunks := make([]string, 5)
		for i := range chunks {
			chunks[i] = fmt.Sprintf(`{"type":"recall","content":"chunk %d"}`, i)
		}
		fx.hindsight.SetResponse(testutil.ResponseBehavior{
			SSE:      chunks,
			SSEDelay: 100 * time.Millisecond,
		})
		rc := startCompanion(t, fx)
		tok := fx.mintToken(t, mainTestSubject)

		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
			"http://"+fx.addr+mainRecallPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("start SSE stream: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("SSE status = %d", resp.StatusCode)
		}
		br := bufio.NewReader(resp.Body)
		firstLine, err := br.ReadString('\n')
		if err != nil || !strings.HasPrefix(firstLine, "data: ") {
			t.Fatalf("first SSE line = %q err=%v", firstLine, err)
		}

		sigAt := time.Now()
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Fatalf("send SIGTERM: %v", err)
		}
		// The listener must stop accepting new connections while the stream
		// is still draining.
		waitListenerClosed(t, fx.addr, 500*time.Millisecond)

		rest, err := io.ReadAll(br)
		if err != nil {
			t.Fatalf("drain read after SIGTERM: %v", err)
		}
		whole := firstLine + string(rest)
		for i := range chunks {
			want := fmt.Sprintf("chunk %d", i)
			if !strings.Contains(whole, want) {
				t.Errorf("drained stream missing %q: %q", want, whole)
			}
		}
		if !strings.Contains(whole, "data: [DONE]") {
			t.Errorf("drained stream missing [DONE]: %q", whole)
		}

		if err := rc.waitExit(t, 3*time.Second); err != nil {
			t.Fatalf("run returned %v, want nil after draining stream", err)
		}
		elapsed := time.Since(sigAt)
		if elapsed < 200*time.Millisecond {
			t.Errorf("process exited after %s, before the stream could drain", elapsed)
		}
		waitMainLog(t, rc.logs, "shutting down", 1*time.Second)
	})

	t.Run("stream exceeding timeout terminates at deadline", func(t *testing.T) {
		fx := newMainFixture(t, func(cfg string) string {
			return replaceMainLine(cfg, `shutdown_timeout: "2s"`, `shutdown_timeout: "200ms"`)
		})
		chunks := make([]string, 10)
		for i := range chunks {
			chunks[i] = fmt.Sprintf(`{"type":"recall","content":"chunk %d"}`, i)
		}
		fx.hindsight.SetResponse(testutil.ResponseBehavior{
			SSE:      chunks,
			SSEDelay: 100 * time.Millisecond,
		})
		rc := startCompanion(t, fx)
		tok := fx.mintToken(t, mainTestSubject)

		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
			"http://"+fx.addr+mainRecallPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("start SSE stream: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("SSE status = %d", resp.StatusCode)
		}
		br := bufio.NewReader(resp.Body)
		firstLine, err := br.ReadString('\n')
		if err != nil || !strings.HasPrefix(firstLine, "data: ") {
			t.Fatalf("first SSE line = %q err=%v", firstLine, err)
		}

		sigAt := time.Now()
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Fatalf("send SIGTERM: %v", err)
		}
		runErr := rc.waitExit(t, 2*time.Second)
		if runErr == nil {
			t.Fatal("run returned nil, want deadline error when stream exceeds shutdown_timeout")
		}
		if !errors.Is(runErr, context.DeadlineExceeded) {
			t.Errorf("run error = %v, want context.DeadlineExceeded", runErr)
		}
		elapsed := time.Since(sigAt)
		if elapsed < 150*time.Millisecond {
			t.Errorf("process terminated after %s, before shutdown_timeout (200ms)", elapsed)
		}
		if elapsed > 1500*time.Millisecond {
			t.Errorf("process terminated after %s, well past shutdown_timeout", elapsed)
		}
		waitListenerClosed(t, fx.addr, 500*time.Millisecond)

		rest, _ := io.ReadAll(br)
		if strings.Contains(firstLine+string(rest), "data: [DONE]") {
			t.Error("stream completed despite exceeding shutdown_timeout")
		}
		waitMainLog(t, rc.logs, "shutting down", 1*time.Second)
	})
}

// TestMainHelperProcess is a subprocess entrypoint that invokes the real main()
// with arguments after "--" so exit codes can be asserted.
func TestMainHelperProcess(t *testing.T) {
	t.Helper()
	if os.Getenv("HINDSIGHT_OIDC_MAIN_HELPER") != "1" {
		return
	}
	var args []string
	for i, a := range os.Args {
		if a == "--" {
			args = os.Args[i+1:]
			break
		}
	}
	os.Args = append([]string{"hindsight-oidc"}, args...)
	main()
	os.Exit(0)
}

func mainHelper(args ...string) *exec.Cmd {
	cmdArgs := append([]string{"-test.run=^TestMainHelperProcess$", "--"}, args...)
	cmd := exec.Command(os.Args[0], cmdArgs...)
	cmd.Env = append(os.Environ(), "HINDSIGHT_OIDC_MAIN_HELPER=1")
	return cmd
}

// TC-CONFIG-11 (exit codes): main exits non-zero on missing config/unknown flag
// and zero when signalled idle.
func TestTCMainConfig11ExitCodes(t *testing.T) {
	t.Run("missing config exits non-zero", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing.yaml")
		cmd := mainHelper("-config", missing)
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		err := cmd.Run()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() == 0 {
			t.Fatalf("main with missing config err=%v, want non-zero exit", err)
		}
		if !strings.Contains(out.String(), "companion exited with error") {
			t.Errorf("missing-config output = %q, want error log line", out.String())
		}
	})

	t.Run("unknown flag exits non-zero", func(t *testing.T) {
		cmd := mainHelper("-not-a-flag")
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		err := cmd.Run()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() == 0 {
			t.Fatalf("main with unknown flag err=%v, want non-zero exit", err)
		}
		if !strings.Contains(out.String(), "companion exited with error") {
			t.Errorf("unknown-flag output = %q, want error log line", out.String())
		}
	})

	t.Run("SIGINT exits zero", func(t *testing.T) {
		fx := newMainFixture(t, nil)
		cmd := mainHelper("-config", fx.cfgPath)
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Start(); err != nil {
			t.Fatalf("start helper: %v", err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		})
		waitMainReady(t, fx.addr)
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			t.Fatalf("signal helper: %v", err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("helper exited with error after SIGINT: %v; output:\n%s", err, out.String())
		}
		output := out.String()
		if !strings.Contains(output, `"msg":"hindsight-oidc starting"`) {
			t.Errorf("helper output missing startup log: %s", output)
		}
		if !strings.Contains(output, `"msg":"shutting down"`) {
			t.Errorf("helper output missing shutdown log: %s", output)
		}
	})
}
