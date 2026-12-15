// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"context"
	"sync"
	"time"

	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/stable"
)

const defaultPIMScheduleCacheTTL = 30 * time.Second

// PrincipalScheduleCache is a bounded, singleflight, generation-guarded
// in-memory read cache keyed by principal ID for a single PIM schedule collection.
//
// Invariants:
//   - Only complete, error-free listings are cached.
//   - Any write (Create/Update/Delete) calls Invalidate(principalID) before and
//     after the mutation, advancing the generation counter so in-flight reads
//     started before the write cannot repopulate stale data.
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
	gen  uint64
	done chan struct{}
	res  map[string]T
	err  error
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

// Get retrieves scheduleID for principalID, coalescing concurrent lookups for the
// same principal via singleflight.
func (c *PrincipalScheduleCache[T]) Get(
	ctx context.Context,
	principalID string,
	scheduleID string,
	fetch func(context.Context) (map[string]T, error),
) (T, bool, error) {
	var zero T
	if c == nil || principalID == "" {
		items, err := fetch(ctx)
		if err != nil {
			return zero, false, err
		}
		v, ok := items[scheduleID]
		return v, ok, nil
	}

	for {
		c.mu.Lock()
		entry, ok := c.entries[principalID]
		if !ok {
			entry = &principalCacheEntry[T]{}
			c.entries[principalID] = entry
		}

		now := c.now()
		if entry.items != nil && now.Before(entry.expiresAt) {
			v, found := entry.items[scheduleID]
			c.mu.Unlock()
			return v, found, nil
		}

		if flight := entry.inFlight; flight != nil && flight.gen == entry.gen {
			c.mu.Unlock()
			select {
			case <-flight.done:
				if flight.err != nil {
					return zero, false, flight.err
				}
				v, found := flight.res[scheduleID]
				return v, found, nil
			case <-ctx.Done():
				return zero, false, ctx.Err()
			}
		}

		startGen := entry.gen
		flight := &principalInFlight[T]{
			gen:  startGen,
			done: make(chan struct{}),
		}
		entry.inFlight = flight
		c.mu.Unlock()

		items, err := fetch(ctx)

		c.mu.Lock()
		flight.res = items
		flight.err = err
		if entry.inFlight == flight {
			entry.inFlight = nil
		}
		// Only publish successful, complete listings if no write invalidated this
		// principal while the request was in-flight.
		if err == nil && entry.gen == startGen {
			if items == nil {
				items = make(map[string]T)
			}
			entry.items = items
			entry.expiresAt = c.now().Add(c.ttl)
		}
		close(flight.done)
		c.mu.Unlock()

		if err != nil {
			return zero, false, err
		}
		v, found := items[scheduleID]
		return v, found, nil
	}
}

// Invalidate clears any cached listing for principalID and advances its generation
// counter so in-flight listings started prior to this call cannot repopulate the cache.
func (c *PrincipalScheduleCache[T]) Invalidate(principalID string) {
	if c == nil || principalID == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	entry, ok := c.entries[principalID]
	if !ok {
		c.entries[principalID] = &principalCacheEntry[T]{gen: 1}
		return
	}
	entry.gen++
	entry.items = nil
	entry.expiresAt = time.Time{}
}

// AssignmentScheduleCache is the typed cache for active PIM for Groups assignment schedules.
type AssignmentScheduleCache = PrincipalScheduleCache[stable.PrivilegedAccessGroupAssignmentSchedule]

// EligibilityScheduleCache is the typed cache for PIM for Groups eligibility schedules.
type EligibilityScheduleCache = PrincipalScheduleCache[stable.PrivilegedAccessGroupEligibilitySchedule]
