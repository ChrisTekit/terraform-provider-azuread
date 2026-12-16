// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPrincipalScheduleCache_SingleflightCoalescesConcurrentReads(t *testing.T) {
	cache := NewPrincipalScheduleCache[string](30 * time.Second)

	var calls atomic.Int32
	fetchStarted := make(chan struct{})
	releaseFetch := make(chan struct{})

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			val, found, err := cache.Get(context.Background(), "p1", "s1", func(ctx context.Context) (map[string]string, error) {
				if calls.Add(1) == 1 {
					close(fetchStarted)
					<-releaseFetch
				}
				return map[string]string{"s1": "v1"}, nil
			})
			if err != nil || !found || val != "v1" {
				t.Errorf("unexpected result: val=%q found=%v err=%v", val, found, err)
			}
		}()
	}

	<-fetchStarted
	close(releaseFetch)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced fetch across 10 concurrent reads, got %d", got)
	}
}

func TestPrincipalScheduleCache_GenerationPreventsStaleRepopulation(t *testing.T) {
	cache := NewPrincipalScheduleCache[string](30 * time.Second)

	var calls atomic.Int32
	fetchStarted := make(chan struct{})
	releaseFetch := make(chan struct{})

	done := make(chan struct{})
	var gotVal string
	go func() {
		defer close(done)
		val, found, err := cache.Get(context.Background(), "P1", "S1", func(ctx context.Context) (map[string]string, error) {
			n := calls.Add(1)
			if n == 1 {
				close(fetchStarted)
				<-releaseFetch
				return map[string]string{"s1": "v1"}, nil
			}
			return map[string]string{"s1": "v2"}, nil
		})
		if err != nil || !found {
			t.Errorf("unexpected result: val=%q found=%v err=%v", val, found, err)
		}
		gotVal = val
	}()

	<-fetchStarted
	// Invalidate while the initial fetch is in-flight: must prevent stale v1 from being cached OR returned.
	cache.Invalidate("p1")
	close(releaseFetch)
	<-done

	if gotVal != "v2" {
		t.Fatalf("expected in-flight caller to re-fetch fresh v2 after invalidation, got %q", gotVal)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 total fetches (stale v1 discarded + fresh v2), got %d", got)
	}

	// Subsequent Get within TTL (even with uppercase UUID) hits cache without calling fetch.
	val, found, err := cache.Get(context.Background(), "P1", "S1", func(ctx context.Context) (map[string]string, error) {
		calls.Add(1)
		return map[string]string{"s1": "v3"}, nil
	})
	if err != nil || !found || val != "v2" {
		t.Fatalf("expected cached v2; got val=%q found=%v err=%v", val, found, err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected cache hit (still 2 fetches), got %d", got)
	}
}

// Regression test for M2: cancelling the leader caller must not abort a coalesced waiter.
func TestPrincipalScheduleCache_LeaderCancellationDoesNotFailWaiter(t *testing.T) {
	cache := NewPrincipalScheduleCache[string](30 * time.Second)
	fetchStarted := make(chan struct{})
	releaseFetch := make(chan struct{})

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan error, 1)
	go func() {
		_, _, err := cache.Get(leaderCtx, "p1", "s1", func(ctx context.Context) (map[string]string, error) {
			close(fetchStarted)
			select {
			case <-releaseFetch:
				return map[string]string{"s1": "ok"}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
		leaderDone <- err
	}()

	<-fetchStarted

	waiterDone := make(chan string, 1)
	waiterErr := make(chan error, 1)
	go func() {
		val, _, err := cache.Get(context.Background(), "p1", "s1", func(ctx context.Context) (map[string]string, error) {
			return map[string]string{"s1": "unexpected-second-fetch"}, nil
		})
		waiterDone <- val
		waiterErr <- err
	}()

	// Wait until waiter joins the in-flight request.
	waitDeadline := time.Now().Add(2 * time.Second)
	for {
		if n := cache.InFlightWaitersForTesting("p1"); n == 2 {
			break
		} else if time.Now().After(waitDeadline) {
			t.Fatalf("timed out waiting for 2 in-flight waiters (actual=%d)", n)
		}
		time.Sleep(time.Millisecond)
	}

	cancelLeader()
	if err := <-leaderDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected leader context.Canceled, got %v", err)
	}

	close(releaseFetch)
	if err := <-waiterErr; err != nil {
		t.Fatalf("waiter failed after leader cancellation: %v", err)
	}
	if got := <-waiterDone; got != "ok" {
		t.Fatalf("expected waiter to get ok, got %q", got)
	}
}

// Regression test for L1: expired inactive entries are evicted.
func TestPrincipalScheduleCache_EvictsExpiredEntries(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	cache := NewPrincipalScheduleCache[string](10 * time.Second)
	cache.SetNowForTesting(func() time.Time { return now })

	_, _, _ = cache.Get(context.Background(), "p1", "s1", func(ctx context.Context) (map[string]string, error) {
		return map[string]string{"s1": "v1"}, nil
	})
	if cache.EntryCount() != 1 {
		t.Fatalf("expected 1 entry, got %d", cache.EntryCount())
	}

	now = now.Add(15 * time.Second)
	_, _, _ = cache.Get(context.Background(), "p2", "s2", func(ctx context.Context) (map[string]string, error) {
		return map[string]string{"s2": "v2"}, nil
	})
	if cache.EntryCount() != 1 {
		t.Fatalf("expected expired p1 evicted leaving only p2 (1 entry), got %d", cache.EntryCount())
	}
}

func TestPrincipalScheduleCache_ErrorsNotCachedAndTTLExpires(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	cache := NewPrincipalScheduleCache[string](10 * time.Second)
	cache.SetNowForTesting(func() time.Time { return now })

	// Failed fetch must not be cached.
	if _, _, err := cache.Get(context.Background(), "p1", "s1", func(ctx context.Context) (map[string]string, error) {
		return nil, errors.New("boom")
	}); err == nil {
		t.Fatalf("expected error")
	}

	val, found, err := cache.Get(context.Background(), "p1", "s1", func(ctx context.Context) (map[string]string, error) {
		return map[string]string{"s1": "fresh"}, nil
	})
	if err != nil || !found || val != "fresh" {
		t.Fatalf("expected fresh after prior error; got val=%q found=%v err=%v", val, found, err)
	}

	// Advance clock past TTL -> must re-fetch.
	now = now.Add(11 * time.Second)
	val, found, err = cache.Get(context.Background(), "p1", "s1", func(ctx context.Context) (map[string]string, error) {
		return map[string]string{"s1": "reloaded"}, nil
	})
	if err != nil || !found || val != "reloaded" {
		t.Fatalf("expected reloaded after TTL; got val=%q found=%v err=%v", val, found, err)
	}
}

// Regression test for Astra M3 + Opus L1: when the last waiter cancels a shared
// flight, a healthy caller arriving immediately must start a fresh flight instead
// of joining the canceled one. Also verifies L1 (idle invalidated/failed entries evicted).
func TestPrincipalScheduleCache_LastWaiterCancelDoesNotPoisonNextCallerAndEvictsIdle(t *testing.T) {
	cache := NewPrincipalScheduleCache[string](1 * time.Minute)
	fetch1Started := make(chan struct{})
	fetch1Done := make(chan struct{})

	ctx1, cancel1 := context.WithCancel(context.Background())
	err1Ch := make(chan error, 1)
	go func() {
		_, _, err := cache.Get(ctx1, "p1", "s1", func(ctx context.Context) (map[string]string, error) {
			close(fetch1Started)
			<-ctx.Done()
			// Hold briefly so caller 2 arrives while fetch1 goroutine is still cleaning up.
			time.Sleep(30 * time.Millisecond)
			close(fetch1Done)
			return nil, ctx.Err()
		})
		err1Ch <- err
	}()

	<-fetch1Started
	cancel1()
	if err := <-err1Ch; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected caller 1 context.Canceled, got %v", err)
	}

	// Caller 2 arrives immediately with a healthy context while fetch1 is still winding down.
	val, found, err := cache.Get(context.Background(), "p1", "s1", func(ctx context.Context) (map[string]string, error) {
		return map[string]string{"s1": "healthy"}, nil
	})
	if err != nil || !found || val != "healthy" {
		t.Fatalf("healthy caller 2 failed after caller 1 cancel: val=%q found=%v err=%v", val, found, err)
	}
	<-fetch1Done

	// Invalidating idle entry and failing a fetch must not leak empty map entries (L1).
	cache.Invalidate("p1")
	_, _, _ = cache.Get(context.Background(), "p-fail", "s1", func(ctx context.Context) (map[string]string, error) {
		return nil, errors.New("boom")
	})
	cache.Invalidate("never-seen")

	// Wait briefly for fetch1's goroutine to finish releasing activeFlights under cache lock.
	deadline := time.Now().Add(2 * time.Second)
	for cache.EntryCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := cache.EntryCount(); got != 0 {
		t.Fatalf("expected 0 leaked idle entries after invalidation/failure, got %d", got)
	}
}
