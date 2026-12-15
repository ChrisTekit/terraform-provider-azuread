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
	go func() {
		defer close(done)
		val, found, err := cache.Get(context.Background(), "p1", "s1", func(ctx context.Context) (map[string]string, error) {
			calls.Add(1)
			close(fetchStarted)
			<-releaseFetch
			return map[string]string{"s1": "v1"}, nil
		})
		if err != nil || !found || val != "v1" {
			t.Errorf("unexpected result: val=%q found=%v err=%v", val, found, err)
		}
	}()

	<-fetchStarted
	// Invalidate while the initial fetch is in-flight: must prevent stale v1 from being cached.
	cache.Invalidate("p1")
	close(releaseFetch)
	<-done

	// Next Get MUST re-fetch (v2) because the in-flight v1 was invalidated before completion.
	val, found, err := cache.Get(context.Background(), "p1", "s1", func(ctx context.Context) (map[string]string, error) {
		calls.Add(1)
		return map[string]string{"s1": "v2"}, nil
	})
	if err != nil || !found || val != "v2" {
		t.Fatalf("expected v2 after generation invalidation; got val=%q found=%v err=%v", val, found, err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 total fetches, got %d", got)
	}

	// Subsequent Get within TTL hits cache without calling fetch.
	val, found, err = cache.Get(context.Background(), "p1", "s1", func(ctx context.Context) (map[string]string, error) {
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

func TestPrincipalScheduleCache_ErrorsNotCachedAndTTLExpires(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	cache := NewPrincipalScheduleCache[string](10 * time.Second)
	cache.now = func() time.Time { return now }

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
