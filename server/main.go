// Command soroauth-server exposes soroauth's offline verification over HTTP,
// for wallets and custody systems that want a pre-submission check without
// embedding Go.
//
// It is stateless and holds no entry secrets: verification rebuilds the signing
// payload from the entry itself and checks the signatures against it, which
// needs public data only. There is no field that accepts a secret, nothing is
// stored, and request bodies are never logged.
//
// The service is hardened for untrusted exposure rather than only for a trusted
// network: request bodies are size-limited, every server timeout is set, the
// number of in-flight verification requests is bounded, and a bearer-token
// authentication check can be configured. It fails closed: a non-loopback bind
// without AUTH_TOKEN refuses to start rather than accepting entries from anyone
// who can reach it. The threat model this makes it fit for is stated in
// docs/verification-service.md; the endpoint contract is server/openapi.yaml.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	soroauth "github.com/soroauth/soroauth-go"
)

// Commit is the git commit hash this binary was built from, set at build time
// via -ldflags "-X main.Commit=<sha>". It identifies the exact build so an
// operator can reproduce or bisect a deployed service.
var Commit = "unknown"

// Defaults for every configurable bound. They are documented in
// docs/verification-service.md, which is the contract an operator reads.
const (
	// defaultAddr binds loopback so the zero-configuration default is not
	// reachable from another host; exposing the service is a deliberate ADDR.
	defaultAddr = "127.0.0.1:8080"
	// defaultMetricsAddr keeps the exposition on loopback too: an operator
	// decides deliberately to expose it, rather than discovering that a deploy
	// exposed it along with the API.
	defaultMetricsAddr       = "127.0.0.1:9090"
	defaultReadTimeout       = 5 * time.Second
	defaultReadHeaderTimeout = 5 * time.Second
	defaultWriteTimeout      = 10 * time.Second
	defaultIdleTimeout       = 120 * time.Second
	defaultShutdownTimeout   = 10 * time.Second
	defaultMaxConcurrent     = 64

	// Rate limits are per caller and apply before the body is read. The
	// defaults are deliberately generous for a verification service — one
	// caller can sustain 50 requests a second, with a burst of 100 after an
	// idle period — while still bounding a caller that tries to starve the
	// rest. They are configurable because a deployment behind its own gateway
	// may want either a tighter or a much looser quota.
	defaultRateLimitPerSecond = 50
	defaultRateLimitBurst     = 100

	// maxRequestBodySize bounds the JSON request body, by default. An
	// authorization entry carries a small invocation tree; the library refuses
	// decoded entries past soroauth.MaxDecodeInputBytes, and the base64 form of
	// such an entry plus its JSON framing fits comfortably under this cap. It
	// is a named constant because the integration tests build an oversize body
	// from it.
	maxRequestBodySize = 1 << 20 // 1 MiB
)

// config is the service's resolved configuration. It is built by loadConfig
// from the environment and is the single place every bound is decided, so the
// tests exercise the same defaults main does.
type config struct {
	// Addr is the API listen address, host:port. A non-loopback host requires
	// AuthToken (see loadConfig).
	Addr string
	// MetricsAddr is the Prometheus listen address. "off", "none" or "-"
	// disables the metrics server.
	MetricsAddr string
	// AuthToken is the raw AUTH_TOKEN value. Used directly when the value
	// contains the richer id:token:ops;... syntax (set by a library caller
	// or a test, never from loadConfig's environment parsing).
	AuthToken string
	// AuthTokens are the bearer tokens /verify and /risk accept, parsed from
	// AUTH_TOKEN by loadConfig via splitTokens. A comma in AUTH_TOKEN separates
	// several plain tokens: each gets a distinct caller identity for the rate
	// limiter. Empty means no authentication, which is only allowed on a
	// loopback bind.
	AuthTokens []string

	// Authenticator decides whether a request may invoke an operation.
	// loadConfig installs either openLoopbackAuthenticator (unauthenticated
	// loopback binds) or a bearerTokenAuthenticator parsed from AuthToken.
	// A caller using this package as a library may replace it with any
	// Authenticator — mTLS, OIDC, HMAC — by setting it on the config
	// before calling newServer.
	Authenticator Authenticator

	ReadTimeout       time.Duration
	ReadHeaderTimeout time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration

	// MaxBodyBytes is the request body cap.
	MaxBodyBytes int64
	// MaxConcurrentRequests bounds the number of /verify handlers running at
	// once. A request over the bound is refused with 503 rather than queued.
	MaxConcurrentRequests int

	// AuditLog is the path of the append-only decision-record file. Empty
	// disables records.
	AuditLog string
	// AuditSink receives one record per decision. main builds it from
	// AuditLog; tests inject one directly.
	AuditSink AuditSink
	// RateLimitPerSecond is the sustained per-caller request rate. A request
	// over the rate is refused with 429 and Retry-After before its body is
	// read, so the expensive decode never starts.
	RateLimitPerSecond int
	// RateLimitBurst is the per-caller bucket depth: how many requests may be
	// made back-to-back after an idle period.
	RateLimitBurst int

	// Logger receives the structured request log. main sets a JSON handler on
	// stderr; tests capture it.
	Logger *slog.Logger
}

// defaultConfig is the configuration the integration tests serve, and the base
// loadConfig applies the environment to. It carries no auth token and binds
// loopback, so it is safe by construction.
func defaultConfig() config {
	return config{
		Addr:                  defaultAddr,
		MetricsAddr:           defaultMetricsAddr,
		ReadTimeout:           defaultReadTimeout,
		ReadHeaderTimeout:     defaultReadHeaderTimeout,
		WriteTimeout:          defaultWriteTimeout,
		IdleTimeout:           defaultIdleTimeout,
		ShutdownTimeout:       defaultShutdownTimeout,
		MaxBodyBytes:          maxRequestBodySize,
		MaxConcurrentRequests: defaultMaxConcurrent,
		RateLimitPerSecond:    defaultRateLimitPerSecond,
		RateLimitBurst:        defaultRateLimitBurst,
	}
}

// loadConfig resolves the environment into a config, failing closed on a
// malformed bound and on a non-loopback bind with no authentication. getenv is
// os.Getenv in main and a fixture in the tests, so the parsing is exercised
// without mutating the process environment.
func loadConfig(getenv func(string) string) (config, error) {
	cfg := defaultConfig()
	cfg.Addr = valueOr(getenv("ADDR"), cfg.Addr)
	cfg.MetricsAddr = valueOr(getenv("METRICS_ADDR"), cfg.MetricsAddr)
	cfg.AuditLog = getenv("AUDIT_LOG")
	raw := getenv("AUTH_TOKEN")
	cfg.AuthToken = raw
	var err error
	if cfg.AuthTokens, err = splitTokens(raw); err != nil {
		return config{}, err
	}
	if cfg.ReadTimeout, err = durationEnv(getenv, "READ_TIMEOUT", cfg.ReadTimeout); err != nil {
		return config{}, err
	}
	if cfg.ReadHeaderTimeout, err = durationEnv(getenv, "READ_HEADER_TIMEOUT", cfg.ReadHeaderTimeout); err != nil {
		return config{}, err
	}
	if cfg.WriteTimeout, err = durationEnv(getenv, "WRITE_TIMEOUT", cfg.WriteTimeout); err != nil {
		return config{}, err
	}
	if cfg.IdleTimeout, err = durationEnv(getenv, "IDLE_TIMEOUT", cfg.IdleTimeout); err != nil {
		return config{}, err
	}
	if cfg.MaxBodyBytes, err = int64Env(getenv, "MAX_BODY_BYTES", cfg.MaxBodyBytes); err != nil {
		return config{}, err
	}
	if cfg.MaxConcurrentRequests, err = intEnv(getenv, "MAX_CONCURRENT_REQUESTS", cfg.MaxConcurrentRequests); err != nil {
		return config{}, err
	}
	if cfg.RateLimitPerSecond, err = intEnv(getenv, "RATE_LIMIT_PER_SECOND", cfg.RateLimitPerSecond); err != nil {
		return config{}, err
	}
	if cfg.RateLimitBurst, err = intEnv(getenv, "RATE_LIMIT_BURST", cfg.RateLimitBurst); err != nil {
		return config{}, err
	}

	if cfg.MaxBodyBytes <= 0 {
		return config{}, fmt.Errorf("MAX_BODY_BYTES must be positive, got %d", cfg.MaxBodyBytes)
	}
	if cfg.MaxConcurrentRequests <= 0 {
		return config{}, fmt.Errorf("MAX_CONCURRENT_REQUESTS must be positive, got %d", cfg.MaxConcurrentRequests)
	}
	if cfg.RateLimitPerSecond <= 0 {
		return config{}, fmt.Errorf("RATE_LIMIT_PER_SECOND must be positive, got %d", cfg.RateLimitPerSecond)
	}
	if cfg.RateLimitBurst <= 0 {
		return config{}, fmt.Errorf("RATE_LIMIT_BURST must be positive, got %d", cfg.RateLimitBurst)
	}
	if cfg.RateLimitBurst < cfg.RateLimitPerSecond {
		return config{}, fmt.Errorf("RATE_LIMIT_BURST (%d) must be at least RATE_LIMIT_PER_SECOND (%d)",
			cfg.RateLimitBurst, cfg.RateLimitPerSecond)
	}
	// Fail closed rather than warn: a warning nobody reads is how a service
	// ends up on a public interface with no authentication.
	if !isLoopbackAddr(cfg.Addr) && cfg.AuthToken == "" {
		return config{}, fmt.Errorf(
			"refusing to bind %q without AUTH_TOKEN: set a bearer token, or bind a loopback address such as 127.0.0.1:8080",
			cfg.Addr)
	}

	// Install the Authenticator the handlers will use. A bind with tokens
	// gets the bearer-token scheme; a loopback bind with no token keeps the
	// open behaviour, behind a named authenticator so a reader can see which
	// path it took.
	if len(cfg.AuthTokens) > 0 {
		a, err := newBearerTokenAuthenticatorFromTokens(cfg.AuthTokens)
		if err != nil {
			return config{}, fmt.Errorf("AUTH_TOKEN: %w", err)
		}
		cfg.Authenticator = a
	} else {
		cfg.Authenticator = openLoopbackAuthenticator{}
	}
	return cfg, nil
}

// isLoopbackAddr reports whether a host:port address names a loopback
// interface. An empty host (":8080", every interface) is not loopback.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		// No port: treat the whole string as the host.
		host = addr
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// metricsDisabled reports whether the metrics endpoint was turned off by name.
func metricsDisabled(addr string) bool {
	switch strings.ToLower(strings.TrimSpace(addr)) {
	case "", "off", "none", "-":
		return true
	default:
		return false
	}
}

// splitTokens parses AUTH_TOKEN. One token is the common case; commas allow a
// deployment to give each caller its own credential for per-caller rate limits.
// Empty entries are rejected: a leading or trailing comma is a configuration
// mistake, not a request to authenticate with the empty string.
func splitTokens(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	tokens := make([]string, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			return nil, fmt.Errorf("AUTH_TOKEN contains an empty entry; use comma-separated non-empty tokens")
		}
		tokens = append(tokens, token)
	}
	return tokens, nil
}

func valueOr(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}

func durationEnv(getenv func(string) string, key string, fallback time.Duration) (time.Duration, error) {
	raw := getenv(key)
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return d, nil
}

func int64Env(getenv func(string) string, key string, fallback int64) (int64, error) {
	raw := getenv(key)
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return n, nil
}

func intEnv(getenv func(string) string, key string, fallback int) (int, error) {
	raw := getenv(key)
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return n, nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Printf("soroauth-server %s (commit: %s)\n", soroauth.Version, Commit)
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(1)
	}
	cfg.Logger = logger

	if cfg.AuditLog != "" {
		auditFile, err := os.OpenFile(cfg.AuditLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			logger.Error("opening audit log", "path", cfg.AuditLog, "error", err)
			os.Exit(1)
		}
		defer func() { _ = auditFile.Close() }()
		cfg.AuditSink = NewJSONAuditSink(auditFile)
	}

	srv := newServer(cfg)

	api := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv.handler(),
		ReadTimeout:       cfg.ReadTimeout,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
	}

	var metrics *http.Server
	if !metricsDisabled(cfg.MetricsAddr) {
		metrics = &http.Server{
			Addr:              cfg.MetricsAddr,
			Handler:           srv.metricsHandler(),
			ReadTimeout:       cfg.ReadTimeout,
			ReadHeaderTimeout: cfg.ReadHeaderTimeout,
			WriteTimeout:      cfg.WriteTimeout,
			IdleTimeout:       cfg.IdleTimeout,
		}
	}

	errCh := make(chan error, 2)
	go func() {
		logger.Info("starting API server", "addr", cfg.Addr)
		if err := api.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("API server: %w", err)
		}
	}()
	if metrics != nil {
		go func() {
			logger.Info("starting metrics server", "addr", cfg.MetricsAddr)
			if err := metrics.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("metrics server: %w", err)
			}
		}()
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-errCh:
		logger.Error("server failed", "error", err)
		os.Exit(1)
	case <-stop:
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	// API first, then metrics: a scrape during shutdown should still find a
	// live process until the API it describes has drained.
	if err := api.Shutdown(ctx); err != nil {
		logger.Error("API server shutdown failed", "error", err)
		os.Exit(1)
	}
	if metrics != nil {
		if err := metrics.Shutdown(ctx); err != nil {
			logger.Error("metrics server shutdown failed", "error", err)
			os.Exit(1)
		}
	}
	logger.Info("server stopped")
}
