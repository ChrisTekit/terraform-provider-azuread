// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package common

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-azure-sdk/sdk/odata"
)

const (
	DefaultReadCacheTTL      = 5 * time.Minute
	defaultSharedFetchWindow = 5 * time.Minute
	defaultEvictInterval     = 30 * time.Second
	evictEntryThreshold      = 256
)

// ReadCache is a TTL-evicting, singleflight, generation-guarded in-memory read
// cache keyed by canonicalized (lowercase) scope key -> item key -> T.
//
// Invariants:
//   - Only error-free listings are cached. Some consumers intentionally cache a
//     bounded prefix (via BoundedODataNextLinkPager) to avoid unbounded pagination
//     over mega-collections; therefore a cache miss (found=false) is NEVER
//     authoritative proof of absence.
//   - Any write calls Invalidate(scopeKey) before and after mutating, advancing
//     the generation counter so in-flight reads started prior to the write cannot
//     repopulate or return stale data.
//   - Shared fetches run with a refcounted detached context so one caller timing
//     out does not abort other coalesced callers that still have remaining budget.
//   - Callers MUST confirm unexpected absence (found=false) directly before
//     marking a resource gone.
type ReadCache[T any] struct {
	ttl                time.Duration
	caseSensitiveItems bool
	now                func() time.Time

	mu                    sync.Mutex
	lastEvict             time.Time
	entriesAfterLastEvict int
	entries               map[string]*readCacheEntry[T]
}

type readCacheEntry[T any] struct {
	gen           uint64
	items         map[string]T
	expiresAt     time.Time
	inFlight      *readCacheInFlight[T]
	activeFlights int
}

type readCacheInFlight[T any] struct {
	gen       uint64
	done      chan struct{}
	cancel    context.CancelFunc
	waiters   int
	cancelled bool
	res       map[string]T
	err       error
}

// NewReadCache creates a new ReadCache with case-insensitive scope and item keys (defaulting TTL to 5m).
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

// NewCaseSensitiveItemReadCache creates a ReadCache whose scope keys are
// case-insensitive (e.g. UUIDs) while item keys preserve exact case (e.g. base64
// Graph assignment IDs where case is significant).
func NewCaseSensitiveItemReadCache[T any](ttl time.Duration) *ReadCache[T] {
	c := NewReadCache[T](ttl)
	c.caseSensitiveItems = true
	return c
}

func canonicalCacheKey(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

func (c *ReadCache[T]) normalizeItemKey(id string) string {
	if c != nil && c.caseSensitiveItems {
		return strings.TrimSpace(id)
	}
	return canonicalCacheKey(id)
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
	iKey := c.normalizeItemKey(itemKey)

	if c == nil || sKey == "" {
		items, err := fetch(ctx)
		if err != nil {
			return zero, false, err
		}
		v, ok := c.itemMapLookup(items, iKey)
		return v, ok, nil
	}

	for {
		if err := ctx.Err(); err != nil {
			return zero, false, err
		}

		c.mu.Lock()
		now := c.now()
		c.maybeEvictLocked(now)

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

		if flight := entry.inFlight; flight != nil && !flight.cancelled && flight.waiters > 0 && flight.gen == entry.gen {
			flight.waiters++
			c.mu.Unlock()

			select {
			case <-flight.done:
				c.mu.Lock()
				stale := entry.gen != flight.gen || flight.cancelled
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
				c.releaseFlightWaiter(entry, flight)
				return zero, false, ctx.Err()
			}
		}

		startGen := entry.gen
		fetchWindow := defaultSharedFetchWindow
		if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
			if rem := time.Until(deadline); rem > fetchWindow {
				fetchWindow = rem
			}
		}
		fetchCtx, fetchCancel := context.WithTimeout(context.WithoutCancel(ctx), fetchWindow)
		flight := &readCacheInFlight[T]{
			gen:     startGen,
			done:    make(chan struct{}),
			cancel:  fetchCancel,
			waiters: 1,
		}
		entry.inFlight = flight
		entry.activeFlights++
		c.mu.Unlock()

		go func() {
			defer fetchCancel()
			rawItems, err := fetch(fetchCtx)

			var normalized map[string]T
			if err == nil {
				normalized = make(map[string]T, len(rawItems))
				for k, v := range rawItems {
					normalized[c.normalizeItemKey(k)] = v
				}
			}

			c.mu.Lock()
			entry.activeFlights--
			flight.res = normalized
			flight.err = err
			if entry.inFlight == flight {
				entry.inFlight = nil
			}
			if err == nil && !flight.cancelled && entry.gen == startGen {
				entry.items = normalized
				entry.expiresAt = c.now().Add(c.ttl)
			} else if entry.inFlight == nil && entry.activeFlights == 0 && entry.items == nil {
				delete(c.entries, sKey)
			}
			close(flight.done)
			c.mu.Unlock()
		}()

		select {
		case <-flight.done:
			c.mu.Lock()
			stale := entry.gen != flight.gen || flight.cancelled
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
			c.releaseFlightWaiter(entry, flight)
			return zero, false, ctx.Err()
		}
	}
}

func (c *ReadCache[T]) releaseFlightWaiter(entry *readCacheEntry[T], flight *readCacheInFlight[T]) {
	c.mu.Lock()
	flight.waiters--
	shouldCancel := flight.waiters <= 0 && !flight.cancelled
	if shouldCancel {
		flight.cancelled = true
		if entry.inFlight == flight {
			entry.inFlight = nil
		}
	}
	c.mu.Unlock()
	if shouldCancel {
		flight.cancel()
	}
}

func (c *ReadCache[T]) maybeEvictLocked(now time.Time) {
	if len(c.entries) == 0 {
		return
	}
	interval := defaultEvictInterval
	if c.ttl > 0 && c.ttl < interval {
		interval = c.ttl
	}
	growthLimit := evictEntryThreshold
	if doubled := c.entriesAfterLastEvict * 2; doubled > growthLimit {
		growthLimit = doubled
	}
	if !c.lastEvict.IsZero() && now.Sub(c.lastEvict) < interval && len(c.entries) <= growthLimit {
		return
	}
	c.evictExpiredLocked(now)
	c.lastEvict = now
	c.entriesAfterLastEvict = len(c.entries)
}

func (c *ReadCache[T]) evictExpiredLocked(now time.Time) {
	for k, e := range c.entries {
		if e.inFlight != nil || e.activeFlights > 0 {
			continue
		}
		if e.items == nil || !now.Before(e.expiresAt) {
			e.items = nil
			e.expiresAt = time.Time{}
			delete(c.entries, k)
		}
	}
}

func (c *ReadCache[T]) itemMapLookup(items map[string]T, targetKey string) (T, bool) {
	var zero T
	for k, v := range items {
		if c.normalizeItemKey(k) == targetKey {
			return v, true
		}
	}
	return zero, false
}

// Invalidate clears any cached listing for scopeKey, advances its generation
// counter, and cancels any superseded in-flight listing so it stops making
// unnecessary Graph calls and cannot repopulate or serve stale results.
func (c *ReadCache[T]) Invalidate(scopeKey string) {
	sKey := canonicalCacheKey(scopeKey)
	if c == nil || sKey == "" {
		return
	}
	var cancelSuperseded context.CancelFunc
	c.mu.Lock()
	entry, ok := c.entries[sKey]
	if ok {
		entry.gen++
		entry.items = nil
		entry.expiresAt = time.Time{}
		if entry.inFlight != nil {
			entry.inFlight.cancelled = true
			cancelSuperseded = entry.inFlight.cancel
			entry.inFlight = nil
		}
		if entry.activeFlights == 0 {
			delete(c.entries, sKey)
		}
	}
	c.mu.Unlock()
	if cancelSuperseded != nil {
		cancelSuperseded()
	}
}

// InvalidateAll clears all cached listings, invalidates and cancels all
// in-flight fetches across every scope (used for destructive operations whose
// affected scopes cannot be enumerated cheaply).
func (c *ReadCache[T]) InvalidateAll() {
	if c == nil {
		return
	}
	var toCancel []context.CancelFunc
	c.mu.Lock()
	for k, entry := range c.entries {
		entry.gen++
		entry.items = nil
		entry.expiresAt = time.Time{}
		if entry.inFlight != nil {
			entry.inFlight.cancelled = true
			toCancel = append(toCancel, entry.inFlight.cancel)
			entry.inFlight = nil
		}
		if entry.activeFlights == 0 {
			delete(c.entries, k)
		}
	}
	c.mu.Unlock()
	for _, cancel := range toCancel {
		cancel()
	}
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

// BoundedODataNextLinkPager is an odata.CustomPager that follows at most
// (maxPages - 1) @odata.nextLink hops so speculative read-cache population
// never paginates unboundedly over mega-collections (e.g. Microsoft Graph SP
// appRoleAssignedTo). Any item beyond the cached prefix falls back cleanly to a
// direct GET on cache miss.
type BoundedODataNextLinkPager struct {
	NextLink  *odata.Link `json:"@odata.nextLink"`
	remaining int
}

// NewBoundedODataNextLinkPager returns a pager that fetches at most maxPages
// total pages (clamped to >= 1).
func NewBoundedODataNextLinkPager(maxPages int) *BoundedODataNextLinkPager {
	if maxPages < 1 {
		maxPages = 1
	}
	return &BoundedODataNextLinkPager{
		remaining: maxPages - 1,
	}
}

func (p *BoundedODataNextLinkPager) NextPageLink() *odata.Link {
	defer func() {
		p.NextLink = nil
	}()
	if p.NextLink == nil || string(*p.NextLink) == "" {
		return nil
	}
	if p.remaining <= 0 {
		return nil
	}
	p.remaining--
	return p.NextLink
}
