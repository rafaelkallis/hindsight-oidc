// Command companion is the entrypoint for hindsight-oidc, the OIDC
// authenticating streaming reverse proxy in front of a self-hosted Hindsight
// memory server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/rafaelkallis/hindsight-oidc/internal/config"
	"github.com/rafaelkallis/hindsight-oidc/internal/obs"
	"github.com/rafaelkallis/hindsight-oidc/internal/oidc"
	"github.com/rafaelkallis/hindsight-oidc/internal/proxy"
	"github.com/rafaelkallis/hindsight-oidc/internal/server"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
			Level: slog.LevelInfo,
			ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
				if len(groups) == 0 && a.Key == slog.TimeKey {
					a.Key = "ts"
				}
				return a
			},
		}))
		logger.Error("companion exited with error", "error", err)
		os.Exit(1)
	}
}

// run executes the companion lifecycle against args (without the program
// name): parse flags, load config, start the OIDC validator, proxy and HTTP
// server, watch SIGHUP for reloads, and drain on SIGINT/SIGTERM. It returns
// nil on a clean shutdown.
func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("hindsight-oidc", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "config.yaml", "path to the YAML configuration file")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}

	levelVar := &slog.LevelVar{}
	levelVar.Set(parseLevel(cfg.Observability.LogLevel))
	logger := newLogger(levelVar, stdout)
	logger.Info("hindsight-oidc starting",
		"listen_addr", cfg.Server.ListenAddr,
		"hindsight_base_url", cfg.Hindsight.BaseURL,
		"config_path", *configPath,
	)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Observability: fresh registry, companion metrics, metrics handler.
	reg := prometheus.NewRegistry()
	o := obs.New(reg, logger)

	// OIDC validator: starts its JWKS cache (initial load + background
	// refresh) immediately; /readyz flips once the initial load succeeds.
	validator := oidc.New(ctx, oidc.Options{
		IssuerURL:              cfg.OIDC.IssuerURL,
		JWKSURL:                cfg.OIDC.JWKSURL,
		Audiences:              cfg.OIDC.Audiences,
		JWKSRefreshInterval:    cfg.OIDC.JWKSRefreshInterval.Duration,
		JWKSMinRefreshCooldown: cfg.OIDC.JWKSMinRefreshCooldown.Duration,
		ClockSkew:              cfg.OIDC.ClockSkew.Duration,
	}, logger)
	defer validator.Close()

	fwd, err := proxy.New(proxy.Options{
		BaseURL:               cfg.Hindsight.BaseURL,
		StreamResponseTimeout: cfg.Server.StreamResponseTimeout.Duration,
		Logger:                logger,
	})
	if err != nil {
		return err
	}

	rc, err := server.BuildRuntimeConfig(cfg, validator, logger)
	if err != nil {
		return err
	}
	srv := server.New(rc, fwd, o, server.Options{
		HealthzPath: cfg.Observability.HealthzPath,
		ReadyzPath:  cfg.Observability.ReadyzPath,
		MetricsPath: cfg.Observability.MetricsPath,
		Logger:      logger,
	})

	httpServer := &http.Server{
		Addr:              cfg.Server.ListenAddr,
		Handler:           o.Middleware(srv.Handler()),
		ReadHeaderTimeout: cfg.Server.ReadHeaderTimeout.Duration,
		MaxHeaderBytes:    *cfg.Server.MaxHeaderBytes,
		// No WriteTimeout / ReadTimeout: they would kill long streaming
		// responses (specification section 4). Stall detection is the
		// proxy's ResponseHeaderTimeout (stream_response_timeout).
	}

	// Reload on SIGHUP: re-read the config file (and env key resolution),
	// build a fresh runtime snapshot, and swap it in atomically. In-flight
	// requests keep the snapshot they started with. The OIDC validator and
	// upstream transport are shared across reloads; restart-only fields
	// (oidc.*, hindsight.base_url, listen/timeouts/limits, observability
	// paths) are not applied until process restart.
	go func() {
		if err := config.ReloadOnSIGHUP(ctx, *configPath, func(c *config.Config) {
			newRC, err := server.BuildRuntimeConfig(c, validator, logger)
			if err != nil {
				logger.Error("configuration reload failed; keeping previous config", "error", err)
				return
			}
			srv.SetConfig(newRC)
			levelVar.Set(parseLevel(c.Observability.LogLevel))
			logger.Info("configuration reloaded")
		}, func(err error) {
			logger.Error("configuration reload failed; keeping previous config", "error", err)
		}); err != nil && !errors.Is(err, context.Canceled) {
			logger.Error("reload watcher stopped", "error", err)
		}
	}()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("companion listening", "addr", cfg.Server.ListenAddr)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	o.SetReady(validator.Ready())
	// Flip the readiness gauge when the JWKS initial load lands (it loads in
	// the background, so poll cheaply until ready or shutdown).
	go func() {
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if validator.Ready() {
					o.SetReady(true)
					return
				}
			}
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout.Duration)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		_ = httpServer.Close()
		return err
	}
	return nil
}

// newLogger builds the process logger writing JSON lines with the "ts" time
// key at the configured level (dynamically adjustable via levelVar for
// reloads). The time attribute is renamed from slog's default "time" to the
// spec's "ts" (FR-6.1).
func newLogger(levelVar *slog.LevelVar, w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: levelVar,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				a.Key = "ts"
			}
			return a
		},
	}))
}

// parseLevel maps the configured log level string to a slog.Level; unknown
// values fall back to info (validation already restricts the accepted set).
func parseLevel(level string) slog.Level {
	switch level {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
