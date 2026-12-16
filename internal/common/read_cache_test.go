// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package common

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-azure-sdk/sdk/odata"
)

func TestReadCache_CaseSensitivityAndNilBypass(t *testing.T) {
	// Default ReadCache: case-insensitive scope & item keys.
	ci := NewReadCache[string](time.Minute)
	var ciFetches atomic.Int32
	fetchCI := func(context.Context) (map[string]string, error) {
		ciFetches.Add(1)
		return map[string]string{"AbCd": "val1"}, nil
	}
	v, ok, err := ci.Get(context.Background(), "SCOPE-1", "abcd", fetchCI)
	if err != nil || !ok || v != "val1" {
		t.Fatalf("case-insensitive lookup failed: v=%q ok=%v err=%v", v, ok, err)
	}
	v2, ok2, err2 := ci.Get(context.Background(), "scope-1", "ABCD", fetchCI)
	if err2 != nil || !ok2 || v2 != "val1" || ciFetches.Load() != 1 {
		t.Fatalf("expected cached case-insensitive hit: v=%q ok=%v err=%v fetches=%d", v2, ok2, err2, ciFetches.Load())
	}

	// Case-sensitive item ReadCache: case-insensitive scope, exact-case item keys (e.g. base64 Graph IDs).
	cs := NewCaseSensitiveItemReadCache[string](time.Minute)
	var csFetches atomic.Int32
	fetchCS := func(context.Context) (map[string]string, error) {
		csFetches.Add(1)
		return map[string]string{
			"AbCd": "upper",
			"abcd": "lower",
		}, nil
	}
	vu, oku, erru := cs.Get(context.Background(), "SP-1", "AbCd", fetchCS)
	vl, okl, errl := cs.Get(context.Background(), "sp-1", "abcd", fetchCS)
	_, okMiss, errMiss := cs.Get(context.Background(), "sp-1", "ABCD", fetchCS)
	if erru != nil || !oku || vu != "upper" || errl != nil || !okl || vl != "lower" || errMiss != nil || okMiss {
		t.Fatalf("case-sensitive item lookup mismatch: upper=(%q,%v,%v) lower=(%q,%v,%v) miss=(%v,%v)", vu, oku, erru, vl, okl, errl, okMiss, errMiss)
	}
	if csFetches.Load() != 1 {
		t.Fatalf("expected 1 fetch for shared scope, got %d", csFetches.Load())
	}

	// Nil cache and empty scope bypass straight to fetch without caching.
	var nilCache *ReadCache[string]
	vn, okn, errn := nilCache.Get(context.Background(), "s", "AbCd", fetchCI)
	if errn != nil || !okn || vn != "val1" {
		t.Fatalf("nil cache bypass failed: v=%q ok=%v err=%v", vn, okn, errn)
	}
	nilCache.Invalidate("s")
	nilCache.InvalidateAll()
}

func TestReadCache_InvalidateCancelsSupersededInFlightFetch(t *testing.T) {
	cache := NewReadCache[string](time.Minute)

	fetchStarted := make(chan struct{})
	firstCanceled := make(chan struct{})
	var fetchCalls atomic.Int32

	fetch := func(ctx context.Context) (map[string]string, error) {
		n := fetchCalls.Add(1)
		if n == 1 {
			close(fetchStarted)
			<-ctx.Done()
			close(firstCanceled)
			return nil, ctx.Err()
		}
		return map[string]string{"item1": "fresh"}, nil
	}

	var wg sync.WaitGroup
	var gotVal string
	var gotOK bool
	var gotErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		gotVal, gotOK, gotErr = cache.Get(context.Background(), "scopeA", "item1", fetch)
	}()

	<-fetchStarted
	if w := cache.InFlightWaitersForTesting("scopeA"); w != 1 {
		t.Fatalf("expected 1 in-flight waiter, got %d", w)
	}

	// Invalidate must cancel the superseded fetch context AND cause the waiting
	// caller to retry and observe the fresh post-invalidation fetch.
	cache.Invalidate("scopeA")

	select {
	case <-firstCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("superseded in-flight fetch context was not canceled by Invalidate")
	}

	wg.Wait()
	if gotErr != nil || !gotOK || gotVal != "fresh" {
		t.Fatalf("expected fresh value after invalidation, got v=%q ok=%v err=%v", gotVal, gotOK, gotErr)
	}
	if fetchCalls.Load() != 2 {
		t.Fatalf("expected 2 fetches (superseded + fresh), got %d", fetchCalls.Load())
	}
}

func TestReadCache_InvalidateAllAndPartialWaiterCancellation(t *testing.T) {
	t.Run("one waiter canceling does not abort sibling waiter; last waiter canceling does", func(t *testing.T) {
		cache := NewReadCache[string](time.Minute)
		started := make(chan struct{})
		release := make(chan struct{})
		var fetchCanceled atomic.Bool

		fetch := func(ctx context.Context) (map[string]string, error) {
			close(started)
			select {
			case <-release:
				return map[string]string{"k": "ok"}, nil
			case <-ctx.Done():
				fetchCanceled.Store(true)
				return nil, ctx.Err()
			}
		}

		ctx1, cancel1 := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		var err1, err2 error
		var val2 string

		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _, err1 = cache.Get(ctx1, "scope1", "k", fetch)
		}()
		<-started
		go func() {
			defer wg.Done()
			val2, _, err2 = cache.Get(context.Background(), "scope1", "k", fetch)
		}()

		// Wait until both waiters are attached to the shared flight.
		deadline := time.Now().Add(2 * time.Second)
		for cache.InFlightWaitersForTesting("scope1") < 2 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}

		// Cancel waiter 1; shared fetch must stay alive for waiter 2.
		cancel1()
		deadline = time.Now().Add(2 * time.Second)
		for cache.InFlightWaitersForTesting("scope1") != 1 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if fetchCanceled.Load() {
			t.Fatal("fetch must not be canceled while a second waiter is still active")
		}

		close(release)
		wg.Wait()
		if !errors.Is(err1, context.Canceled) {
			t.Fatalf("expected waiter 1 context.Canceled, got %v", err1)
		}
		if err2 != nil || val2 != "ok" {
			t.Fatalf("expected waiter 2 to succeed, got val=%q err=%v", val2, err2)
		}
	})

	t.Run("longer caller deadline propagates to shared fetch context", func(t *testing.T) {
		cache := NewReadCache[string](time.Minute)
		longCtx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()

		var seenRemaining time.Duration
		_, _, err := cache.Get(longCtx, "scopeLong", "k", func(ctx context.Context) (map[string]string, error) {
			if dl, ok := ctx.Deadline(); ok {
				seenRemaining = time.Until(dl)
			}
			return map[string]string{"k": "v"}, nil
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if seenRemaining < 10*time.Minute {
			t.Fatalf("expected shared fetch deadline >= 10m from caller context, got %v", seenRemaining)
		}
	})

	t.Run("InvalidateAll cancels in-flight fetch and evicts entries", func(t *testing.T) {
		cache := NewReadCache[string](time.Minute)
		_, _, _ = cache.Get(context.Background(), "s1", "k", func(context.Context) (map[string]string, error) {
			return map[string]string{"k": "v1"}, nil
		})
		_, _, _ = cache.Get(context.Background(), "s2", "k", func(context.Context) (map[string]string, error) {
			return map[string]string{"k": "v2"}, nil
		})
		if cache.EntryCount() != 2 {
			t.Fatalf("expected 2 cached entries, got %d", cache.EntryCount())
		}
		cache.InvalidateAll()
		if cache.EntryCount() != 0 {
			t.Fatalf("expected 0 entries after InvalidateAll, got %d", cache.EntryCount())
		}
	})

	t.Run("errors are not cached and TTL expiry evicts idle entries", func(t *testing.T) {
		cache := NewReadCache[string](10 * time.Second)
		now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
		cache.SetNowForTesting(func() time.Time { return now })

		boom := errors.New("graph 500")
		if _, _, err := cache.Get(context.Background(), "sErr", "k", func(context.Context) (map[string]string, error) {
			return nil, boom
		}); !errors.Is(err, boom) {
			t.Fatalf("expected error %v, got %v", boom, err)
		}
		if cache.EntryCount() != 0 {
			t.Fatalf("failed fetch must not retain entry, got %d", cache.EntryCount())
		}

		_, _, _ = cache.Get(context.Background(), "sOld", "k", func(context.Context) (map[string]string, error) {
			return map[string]string{"k": "old"}, nil
		})
		now = now.Add(30 * time.Second)
		_, _, _ = cache.Get(context.Background(), "sNew", "k", func(context.Context) (map[string]string, error) {
			return map[string]string{"k": "new"}, nil
		})
		if cache.EntryCount() != 1 {
			t.Fatalf("expected expired sOld to be evicted leaving only sNew, got %d entries", cache.EntryCount())
		}
	})
}

func TestBoundedODataNextLinkPager(t *testing.T) {
	link1 := odata.Link("https://graph.microsoft.com/v1.0/items?page=2")
	link2 := odata.Link("https://graph.microsoft.com/v1.0/items?page=3")
	link3 := odata.Link("https://graph.microsoft.com/v1.0/items?page=4")

	// maxPages=3 allows 2 nextLink hops (page 1 -> page 2 -> page 3) and stops before page 4.
	p := NewBoundedODataNextLinkPager(3)
	p.NextLink = &link1
	if got := p.NextPageLink(); got == nil || *got != link1 {
		t.Fatalf("hop 1 expected %q, got %v", link1, got)
	}
	// NextLink must be cleared after each call to prevent infinite loops if SDK reuses pager.
	if got := p.NextPageLink(); got != nil {
		t.Fatalf("expected nil when NextLink not refreshed, got %v", got)
	}

	p.NextLink = &link2
	if got := p.NextPageLink(); got == nil || *got != link2 {
		t.Fatalf("hop 2 expected %q, got %v", link2, got)
	}

	p.NextLink = &link3
	if got := p.NextPageLink(); got != nil {
		t.Fatalf("hop 3 exceeded maxPages=3; expected nil, got %v", got)
	}

	// Clamping maxPages <= 0 to 1 allows zero nextLink hops.
	pMin := NewBoundedODataNextLinkPager(0)
	pMin.NextLink = &link1
	if got := pMin.NextPageLink(); got != nil {
		t.Fatalf("maxPages=0 clamped to 1 must not follow nextLink, got %v", got)
	}

	// Empty link string returns nil without consuming remaining hops.
	empty := odata.Link("")
	pEmpty := NewBoundedODataNextLinkPager(2)
	pEmpty.NextLink = &empty
	if got := pEmpty.NextPageLink(); got != nil {
		t.Fatalf("expected nil for empty link, got %v", got)
	}
}
