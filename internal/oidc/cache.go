package oidc

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// keyCache holds the currently published JWKS signing keys in memory. It
// refreshes itself in the background at Options.JWKSRefreshInterval, and
// callers can force an on-demand refresh (unknown kid) that is coalesced
// via singleflight and throttled by a minimum cooldown.
//
// A failed refresh never evicts previously loaded keys: the cache keeps the
// last successfully fetched set until a fetch succeeds again.
type keyCache struct {
	fetcher *jwksFetcher
	logger  *slog.Logger

	refreshInterval time.Duration
	minCooldown     time.Duration

	mu    sync.RWMutex
	keys  map[string]*Key
	ready bool

	// lastAttempt is the completion time of the last refresh attempt,
	// successful or not. The cooldown measures time between ATTEMPTS, so a
	// failed fetch also arms the storm guard (an issuer outage must not turn
	// every rejected request into a JWKS fetch). Guarded by refreshMu.
	refreshMu   sync.Mutex
	lastAttempt time.Time

	ctx    context.Context
	cancel context.CancelFunc

	group singleflight.Group

	stopOnce sync.Once
	done     chan struct{}
	wg       sync.WaitGroup
}

// newKeyCache builds a cache and immediately attempts an initial load in
// the background (the constructor does not block on the network).
func newKeyCache(ctx context.Context, fetcher *jwksFetcher, o Options, logger *slog.Logger) *keyCache {
	cacheCtx, cancel := context.WithCancel(ctx)
	c := &keyCache{
		fetcher:         fetcher,
		logger:          logger,
		refreshInterval: o.JWKSRefreshInterval,
		minCooldown:     o.JWKSMinRefreshCooldown,
		done:            make(chan struct{}),
		ctx:             cacheCtx,
		cancel:          cancel,
	}
	if logger == nil {
		c.logger = slog.Default()
	}
	c.wg.Add(2)
	go func() {
		defer c.wg.Done()
		c.initialLoad(cacheCtx)
	}()
	go func() {
		defer c.wg.Done()
		c.refreshLoop(cacheCtx)
	}()
	return c
}

// failureRetryDelay is how soon a FAILED refresh is retried (bounded by the
// configured refresh interval): without it, an issuer outage that outlasts a
// fetch would delay recovery by a full JWKSRefreshInterval (15m in
// production). A variable (not a const) only so tests can shrink it;
// production code must not write it.
var failureRetryDelay = 5 * time.Second

// staleRetryThreshold is how long after the last refresh attempt a signature
// failure against a CACHED kid may waive the on-demand cooldown. A variable
// (not a const) only so tests can shrink it; production code must not write
// it.
var staleRetryThreshold = 5 * time.Second

// initialLoad performs the first JWKS fetch. Until it succeeds the cache is
// not Ready. A failed first load is retried promptly (at failureRetryDelay,
// bounded by the refresh interval) so the cache becomes Ready shortly after
// the issuer returns, not at the next periodic tick.
func (c *keyCache) initialLoad(ctx context.Context) {
	for {
		_, err := c.refresh(ctx, false, false)
		if err == nil {
			return
		}
		if errors.Is(err, context.Canceled) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(c.refreshInterval, failureRetryDelay)):
		}
	}
}

// refreshLoop refreshes periodically until ctx is done. Failures are logged
// and never wipe cached keys; a failed tick is followed by a short retry.
func (c *keyCache) refreshLoop(ctx context.Context) {
	timer := time.NewTimer(c.refreshInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			c.stopOnce.Do(func() { close(c.done) })
			return
		case <-timer.C:
			_, err := c.refresh(ctx, false, false)
			delay := c.refreshInterval
			if err != nil {
				delay = min(c.refreshInterval, failureRetryDelay)
			}
			timer.Reset(delay)
		}
	}
}

// refresh fetches the current key set and installs it on success. When
// enforceCooldown is true the fetch is skipped if any refresh attempt
// (successful or failed) happened within the last minCooldown — the storm
// guard covers failures too. staleEnough relaxes that guard down to
// staleRetryThreshold when the caller has positive evidence the cached key is
// stale (a signature failure against a cached kid).
func (c *keyCache) refresh(ctx context.Context, enforceCooldown, staleEnough bool) (map[string]*Key, error) {
	c.refreshMu.Lock()
	if enforceCooldown && !c.lastAttempt.IsZero() {
		elapsed := time.Since(c.lastAttempt)
		allowed := c.minCooldown
		if staleEnough && staleRetryThreshold < allowed {
			allowed = staleRetryThreshold
		}
		if elapsed < allowed {
			c.refreshMu.Unlock()
			return nil, errCooldown
		}
	}
	c.refreshMu.Unlock()

	keys, err := c.fetcher.fetch(ctx)

	c.refreshMu.Lock()
	c.lastAttempt = time.Now()
	c.refreshMu.Unlock()

	if err != nil {
		if !errors.Is(err, context.Canceled) {
			c.logger.Error("oidc: jwks refresh failed; keeping previously cached keys", "error", err)
		}
		return nil, err
	}

	c.mu.Lock()
	c.keys = keys
	c.ready = true
	c.mu.Unlock()
	return keys, nil
}

// errCooldown is returned by refresh when the cooldown was still active; it
// is internal and never surfaces from ParseAndValidate.
var errCooldown = errors.New("oidc: jwks refresh cooldown active")

// refreshOnDemand forces a JWKS refresh for an unknown kid, coalescing
// concurrent callers through singleflight and throttling by the minimum
// cooldown (FR-1.5). staleEnough relaxes the cooldown to staleRetryThreshold
// for callers with positive evidence that the cached key is stale (a
// signature failure against a cached kid). Concurrent callers within one
// refresh share the result; callers inside the (unwaived) cooldown get the
// current (stale) key set with no network call.
func (c *keyCache) refreshOnDemand(staleEnough bool) (map[string]*Key, error) {
	v, err, _ := c.group.Do("jwks", func() (any, error) {
		keys, err := c.refresh(c.refreshCtx(), true, staleEnough)
		if errors.Is(err, errCooldown) {
			// Cooldown active: serve the cached set; the caller decides
			// whether it is usable (it will not be, for the unknown kid —
			// the token is then rejected with ErrInvalidSignature).
			return c.snapshot(), nil
		}
		if err != nil {
			return nil, err
		}
		return keys, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(map[string]*Key), nil
}

// refreshCtx returns the context the cache was constructed with (kept
// package-lifetime for background refreshes and on-demand fetches).
func (c *keyCache) refreshCtx() context.Context { return c.ctx }

// snapshot returns a copy of the current key set (nil when nothing is
// cached).
func (c *keyCache) snapshot() map[string]*Key {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.keys == nil {
		return nil
	}
	out := make(map[string]*Key, len(c.keys))
	for kid, k := range c.keys {
		out[kid] = k
	}
	return out
}

// lookup returns the key with the given kid from the cache.
func (c *keyCache) lookup(kid string) (*Key, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	k, ok := c.keys[kid]
	return k, ok
}

// Ready reports whether an initial JWKS fetch has succeeded (readiness
// signal for /readyz, FR-1.6 / FR-6.3).
func (c *keyCache) Ready() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ready
}

// Close stops the background refresh loop and waits for all background
// goroutines to exit (safe to call multiple times).
func (c *keyCache) Close() {
	c.cancel()
	c.wg.Wait()
}
