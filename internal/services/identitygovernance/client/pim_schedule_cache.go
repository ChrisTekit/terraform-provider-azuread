// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/stable"
)

const (
	defaultPIMScheduleCacheTTL = 30 * time.Second
	defaultSharedFetchTimeout  = 5 * time.Minute
)

// PrincipalScheduleCache is a TTL-evicting, singleflight, generation-guarded
// in-memory read cache keyed by canonicalized (lowercase) principal ID for a
// single PIM schedule collection.
//
// Invariants:
//   - Only complete, error-free listings are cached.
//   - Any write (Create/Update/Delete) calls Invalidate(principalID) before and
//     after the mutation, advancing the generation counter so in-flight reads
//     started before the write cannot repopulate stale data OR return stale data
//     to waiting callers.
//   - Shared fetches run with a refcounted detached context so one caller timing
//     out does not abort other coalesced callers that still have remaining budget.
//   - Callers MUST confirm unexpected absence (cache hit returning found=false)
//     via a direct GET before calling MarkAsGone.
type PrincipalScheduleCache[T any] struct {
	ttl time.Duration
	now func() time.Time

	mu      sync.Mutex
	entries map[string]*principalCacheEntry[T]
}

type principalCacheEntry[T any] struct {
	gen       uint64
	items     map[string]T
	expiresAt time.Time
	inFlight  *principalInFlight[T]
}

type principalInFlight[T any] struct {
	gen     uint64
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	res     map[string]T
	err     error
}

// NewPrincipalScheduleCache creates a new PrincipalScheduleCache with the given TTL.
func NewPrincipalScheduleCache[T any](ttl time.Duration) *PrincipalScheduleCache[T] {
	if ttl <= 0 {
		ttl = defaultPIMScheduleCacheTTL
	}
	return &PrincipalScheduleCache[T]{
		ttl:     ttl,
		now:     time.Now,
		entries: make(map[string]*principalCacheEntry[T]),
	}
}

func canonicalKey(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

// Get retrieves scheduleID for principalID, coalescing concurrent lookups for the
// same principal via singleflight.
func (c *PrincipalScheduleCache[T]) Get(
	ctx context.Context,
	principalID string,
	scheduleID string,
	fetch func(context.Context) (map[string]T, error),
) (T, bool, error) {
	var zero T
	pKey := canonicalKey(principalID)
	sKey := canonicalKey(scheduleID)

	if c == nil || pKey == "" {
		items, err := fetch(ctx)
		if err != nil {
			return zero, false, err
		}
		v, ok := canonicalLookup(items, sKey)
		return v, ok, nil
	}

	for {
		if err := ctx.Err(); err != nil {
			return zero, false, err
		}

		c.mu.Lock()
		now := c.now()
		c.evictExpiredLocked(now)

		entry, ok := c.entries[pKey]
		if !ok {
			entry = &principalCacheEntry[T]{}
			c.entries[pKey] = entry
		}

		if entry.items != nil && now.Before(entry.expiresAt) {
			v, found := entry.items[sKey]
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
					// A write invalidated this principal while the flight was running; re-fetch fresh data.
					continue
				}
				if flight.err != nil {
					return zero, false, flight.err
				}
				v, found := flight.res[sKey]
				return v, found, nil

			case <-ctx.Done():
				c.releaseFlightWaiter(flight)
				return zero, false, ctx.Err()
			}
		}

		startGen := entry.gen
		fetchCtx, fetchCancel := context.WithTimeout(context.WithoutCancel(ctx), defaultSharedFetchTimeout)
		flight := &principalInFlight[T]{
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
					normalized[canonicalKey(k)] = v
				}
			}

			c.mu.Lock()
			flight.res = normalized
			flight.err = err
			if entry.inFlight == flight {
				entry.inFlight = nil
			}
			// Only publish successful, complete listings if no write invalidated this
			// principal while the request was in-flight.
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
			v, found := flight.res[sKey]
			return v, found, nil

		case <-ctx.Done():
			c.releaseFlightWaiter(flight)
			return zero, false, ctx.Err()
		}
	}
}

func (c *PrincipalScheduleCache[T]) releaseFlightWaiter(flight *principalInFlight[T]) {
	c.mu.Lock()
	flight.waiters--
	shouldCancel := flight.waiters <= 0
	c.mu.Unlock()
	if shouldCancel {
		flight.cancel()
	}
}

func (c *PrincipalScheduleCache[T]) evictExpiredLocked(now time.Time) {
	for k, e := range c.entries {
		if e.inFlight == nil && e.items != nil && !now.Before(e.expiresAt) {
			e.items = nil
			e.expiresAt = time.Time{}
			delete(c.entries, k)
		}
	}
}

func canonicalLookup[T any](items map[string]T, targetKey string) (T, bool) {
	var zero T
	for k, v := range items {
		if canonicalKey(k) == targetKey {
			return v, true
		}
	}
	return zero, false
}

// Invalidate clears any cached listing for principalID and advances its generation
// counter so in-flight listings started prior to this call cannot repopulate or
// serve stale results.
func (c *PrincipalScheduleCache[T]) Invalidate(principalID string) {
	pKey := canonicalKey(principalID)
	if c == nil || pKey == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	entry, ok := c.entries[pKey]
	if !ok {
		c.entries[pKey] = &principalCacheEntry[T]{gen: 1}
		return
	}
	entry.gen++
	entry.items = nil
	entry.expiresAt = time.Time{}
}

// EntryCount returns the number of active entries currently retained (for tests).
func (c *PrincipalScheduleCache[T]) EntryCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// AssignmentScheduleCache is the typed cache for active PIM for Groups assignment schedules.
type AssignmentScheduleCache = PrincipalScheduleCache[stable.PrivilegedAccessGroupAssignmentSchedule]

// EligibilityScheduleCache is the typed cache for PIM for Groups eligibility schedules.
type EligibilityScheduleCache = PrincipalScheduleCache[stable.PrivilegedAccessGroupEligibilitySchedule]
