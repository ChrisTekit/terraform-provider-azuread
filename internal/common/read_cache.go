// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package common

import (
	"context"
	"strings"
	"sync"
	"time"
)

const (
	DefaultReadCacheTTL      = 15 * time.Minute
	defaultSharedFetchWindow = 5 * time.Minute
)

// ReadCache is a TTL-evicting, singleflight, generation-guarded in-memory read
// cache keyed by canonicalized (lowercase) scope key -> item key -> T.
//
// Invariants:
//   - Only complete, error-free listings are cached.
//   - Any write calls Invalidate(scopeKey) before and after mutating, advancing
//     the generation counter so in-flight reads started prior to the write cannot
//     repopulate or return stale data.
//   - Shared fetches run with a refcounted detached context so one caller timing
//     out does not abort other coalesced callers that still have remaining budget.
//   - Callers MUST confirm unexpected absence (found=false) directly before
//     marking a resource gone.
type ReadCache[T any] struct {
	ttl time.Duration
	now func() time.Time

	mu      sync.Mutex
	entries map[string]*readCacheEntry[T]
}

type readCacheEntry[T any] struct {
	gen       uint64
	items     map[string]T
	expiresAt time.Time
	inFlight  *readCacheInFlight[T]
}

type readCacheInFlight[T any] struct {
	gen     uint64
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	res     map[string]T
	err     error
}

// NewReadCache creates a new ReadCache with the given TTL (defaulting to 15m).
func NewReadCache[T any](ttl time.Duration) *ReadCache[T] {
	if ttl <= 0 {
		ttl = DefaultReadCacheTTL
	}
	return &ReadCache[T]{
		ttl:     ttl,
		now:     time.Now,
		entries: make(map[string]*readCacheEntry[T]),
	}
}

func canonicalCacheKey(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

// Get retrieves itemKey within scopeKey, coalescing concurrent lookups for the
// same scopeKey via singleflight.
func (c *ReadCache[T]) Get(
	ctx context.Context,
	scopeKey string,
	itemKey string,
	fetch func(context.Context) (map[string]T, error),
) (T, bool, error) {
	var zero T
	sKey := canonicalCacheKey(scopeKey)
	iKey := canonicalCacheKey(itemKey)

	if c == nil || sKey == "" {
		items, err := fetch(ctx)
		if err != nil {
			return zero, false, err
		}
		v, ok := canonicalMapLookup(items, iKey)
		return v, ok, nil
	}

	for {
		if err := ctx.Err(); err != nil {
			return zero, false, err
		}

		c.mu.Lock()
		now := c.now()
		c.evictExpiredLocked(now)

		entry, ok := c.entries[sKey]
		if !ok {
			entry = &readCacheEntry[T]{}
			c.entries[sKey] = entry
		}

		if entry.items != nil && now.Before(entry.expiresAt) {
			v, found := entry.items[iKey]
			c.mu.Unlock()
			return v, found, nil
		}

		if flight := entry.inFlight; flight != nil && flight.gen == entry.gen {
			flight.waiters++
			c.mu.Unlock()

			select {
			case <-flight.done:
				c.mu.Lock()
				stale := entry.gen != flight.gen
				c.mu.Unlock()
				if stale {
					continue
				}
				if flight.err != nil {
					return zero, false, flight.err
				}
				v, found := flight.res[iKey]
				return v, found, nil

			case <-ctx.Done():
				c.releaseFlightWaiter(flight)
				return zero, false, ctx.Err()
			}
		}

		startGen := entry.gen
		fetchCtx, fetchCancel := context.WithTimeout(context.WithoutCancel(ctx), defaultSharedFetchWindow)
		flight := &readCacheInFlight[T]{
			gen:     startGen,
			done:    make(chan struct{}),
			cancel:  fetchCancel,
			waiters: 1,
		}
		entry.inFlight = flight
		c.mu.Unlock()

		go func() {
			defer fetchCancel()
			rawItems, err := fetch(fetchCtx)

			var normalized map[string]T
			if err == nil {
				normalized = make(map[string]T, len(rawItems))
				for k, v := range rawItems {
					normalized[canonicalCacheKey(k)] = v
				}
			}

			c.mu.Lock()
			flight.res = normalized
			flight.err = err
			if entry.inFlight == flight {
				entry.inFlight = nil
			}
			if err == nil && entry.gen == startGen {
				entry.items = normalized
				entry.expiresAt = c.now().Add(c.ttl)
			}
			close(flight.done)
			c.mu.Unlock()
		}()

		select {
		case <-flight.done:
			c.mu.Lock()
			stale := entry.gen != flight.gen
			c.mu.Unlock()
			if stale {
				continue
			}
			if flight.err != nil {
				return zero, false, flight.err
			}
			v, found := flight.res[iKey]
			return v, found, nil

		case <-ctx.Done():
			c.releaseFlightWaiter(flight)
			return zero, false, ctx.Err()
		}
	}
}

func (c *ReadCache[T]) releaseFlightWaiter(flight *readCacheInFlight[T]) {
	c.mu.Lock()
	flight.waiters--
	shouldCancel := flight.waiters <= 0
	c.mu.Unlock()
	if shouldCancel {
		flight.cancel()
	}
}

func (c *ReadCache[T]) evictExpiredLocked(now time.Time) {
	for k, e := range c.entries {
		if e.inFlight == nil && e.items != nil && !now.Before(e.expiresAt) {
			e.items = nil
			e.expiresAt = time.Time{}
			delete(c.entries, k)
		}
	}
}

func canonicalMapLookup[T any](items map[string]T, targetKey string) (T, bool) {
	var zero T
	for k, v := range items {
		if canonicalCacheKey(k) == targetKey {
			return v, true
		}
	}
	return zero, false
}

// Invalidate clears any cached listing for scopeKey and advances its generation
// counter so in-flight listings started prior to this call cannot repopulate or
// serve stale results.
func (c *ReadCache[T]) Invalidate(scopeKey string) {
	sKey := canonicalCacheKey(scopeKey)
	if c == nil || sKey == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	entry, ok := c.entries[sKey]
	if !ok {
		c.entries[sKey] = &readCacheEntry[T]{gen: 1}
		return
	}
	entry.gen++
	entry.items = nil
	entry.expiresAt = time.Time{}
}

// EntryCount returns the number of entries currently retained (for tests).
func (c *ReadCache[T]) EntryCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// SetNowForTesting overrides the clock used for TTL checks in tests.
func (c *ReadCache[T]) SetNowForTesting(now func() time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

// InFlightWaitersForTesting returns the active waiter count for scopeKey (for tests).
func (c *ReadCache[T]) InFlightWaitersForTesting(scopeKey string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[canonicalCacheKey(scopeKey)]; e != nil && e.inFlight != nil {
		return e.inFlight.waiters
	}
	return 0
}
