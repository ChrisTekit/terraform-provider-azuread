// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package common

import (
	"context"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxConcurrency = 10
	defaultMinConcurrency = 1
	defaultInitialBackoff = 1 * time.Second
	defaultMaxBackoff     = 60 * time.Second
	defaultMaxJitter      = 250 * time.Millisecond
	maxDrainBodyBytes     = 1 << 20 // 1 MiB
)

// ThrottlingTransportOptions configures a ThrottlingTransport.
type ThrottlingTransportOptions struct {
	MaxConcurrency int
	MinConcurrency int
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
	MaxJitter      time.Duration

	// Now and Sleep are optional hooks for deterministic testing.
	Now    func() time.Time
	Sleep  func(ctx context.Context, d time.Duration) error
	Jitter func(max time.Duration) time.Duration
}

// ThrottlingTransport coordinates HTTP 429 cooldowns, jitter, and adaptive AIMD
// concurrency across all Microsoft Graph clients sharing a provider instance.
//
// It wraps a pooled http.RoundTripper (e.g. client.NewDefaultTransport) and
// sits beneath go-retryablehttp so every HTTP attempt is observed and paced.
// Handling rewindable 429s directly within the request context deadline also
// avoids go-azure-sdk's RetryMax cap aborting early on short Retry-After values.
type ThrottlingTransport struct {
	base http.RoundTripper
	opts ThrottlingTransportOptions

	mu      sync.Mutex
	buckets map[string]*throttleBucket
}

// NewThrottlingTransport wraps base with coordinated 429 pacing and AIMD concurrency control.
func NewThrottlingTransport(base http.RoundTripper, opts ThrottlingTransportOptions) *ThrottlingTransport {
	if base == nil {
		base = http.DefaultTransport
	}
	if opts.MaxConcurrency <= 0 {
		opts.MaxConcurrency = defaultMaxConcurrency
	}
	if opts.MinConcurrency <= 0 {
		opts.MinConcurrency = defaultMinConcurrency
	}
	if opts.MinConcurrency > opts.MaxConcurrency {
		opts.MinConcurrency = opts.MaxConcurrency
	}
	if opts.InitialBackoff <= 0 {
		opts.InitialBackoff = defaultInitialBackoff
	}
	if opts.MaxBackoff <= 0 {
		opts.MaxBackoff = defaultMaxBackoff
	}
	if opts.MaxJitter < 0 {
		opts.MaxJitter = 0
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Sleep == nil {
		opts.Sleep = sleepWithContext
	}
	if opts.Jitter == nil {
		opts.Jitter = func(max time.Duration) time.Duration {
			if max <= 0 {
				return 0
			}
			return time.Duration(rand.Int64N(int64(max)))
		}
	}

	return &ThrottlingTransport{
		base:    base,
		opts:    opts,
		buckets: make(map[string]*throttleBucket),
	}
}

// DefaultThrottlingTransportOptions returns the production defaults for provider-wide pacing.
func DefaultThrottlingTransportOptions() ThrottlingTransportOptions {
	return ThrottlingTransportOptions{
		MaxConcurrency: defaultMaxConcurrency,
		MinConcurrency: defaultMinConcurrency,
		InitialBackoff: defaultInitialBackoff,
		MaxBackoff:     defaultMaxBackoff,
		MaxJitter:      defaultMaxJitter,
	}
}

// CloseIdleConnections forwards idle connection cleanup to the underlying transport if supported.
func (t *ThrottlingTransport) CloseIdleConnections() {
	if c, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// BucketLimit returns the current adaptive concurrency limit for a bucket (intended for diagnostics/tests).
func (t *ThrottlingTransport) BucketLimit(bucketName string) int {
	b := t.bucket(bucketName)
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limit
}

func (t *ThrottlingTransport) bucket(name string) *throttleBucket {
	t.mu.Lock()
	defer t.mu.Unlock()

	b, ok := t.buckets[name]
	if !ok {
		b = &throttleBucket{
			limit:          t.opts.MaxConcurrency,
			minConcurrency: t.opts.MinConcurrency,
			maxConcurrency: t.opts.MaxConcurrency,
		}
		t.buckets[name] = b
	}
	return b
}

// bucketForRequest isolates PIM endpoints from general directory Graph calls so
// throttling in one Graph backend service does not stall unrelated traffic.
func bucketForRequest(req *http.Request) string {
	if req == nil || req.URL == nil {
		return "graph_default"
	}
	p := strings.ToLower(req.URL.Path)
	switch {
	case strings.Contains(p, "/identitygovernance/privilegedaccess/group/"):
		return "pim_group_schedules"
	case strings.Contains(p, "/policies/rolemanagementpolic"):
		return "pim_role_policies"
	default:
		return "graph_default"
	}
}

// RoundTrip executes req with shared cooldowns, AIMD concurrency gating, and
// deadline-bounded 429 retry handling for rewindable requests.
func (t *ThrottlingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	b := t.bucket(bucketForRequest(req))
	rewindable := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil

	for attempt := 0; ; attempt++ {
		if err := t.waitForCooldown(ctx, b); err != nil {
			return nil, err
		}

		epoch, err := b.acquire(ctx)
		if err != nil {
			return nil, err
		}

		// Re-check cooldown after acquiring a slot in case a sibling updated it while we waited.
		if b.remainingCooldown(t.opts.Now()) > 0 {
			b.release()
			continue
		}

		attemptReq := req.Clone(ctx)
		if attempt > 0 && req.GetBody != nil {
			body, bodyErr := req.GetBody()
			if bodyErr != nil {
				b.release()
				return nil, bodyErr
			}
			attemptReq.Body = body
		}

		resp, err := t.base.RoundTrip(attemptReq)
		b.release()
		if err != nil {
			return resp, err
		}

		if resp.StatusCode == http.StatusTooManyRequests {
			retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"), t.opts.Now())
			b.onThrottled(epoch, t.opts.Now(), retryAfter, t.opts.InitialBackoff, t.opts.MaxBackoff)

			if !rewindable {
				return resp, nil
			}

			drainAndClose(resp.Body)
			continue
		}

		if resp.StatusCode == http.StatusServiceUnavailable {
			if retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"), t.opts.Now()); retryAfter > 0 {
				b.extendCooldown(t.opts.Now().Add(retryAfter))
			}
			return resp, nil
		}

		b.onSuccess(epoch)
		return resp, nil
	}
}

func (t *ThrottlingTransport) waitForCooldown(ctx context.Context, b *throttleBucket) error {
	for {
		remaining := b.remainingCooldown(t.opts.Now())
		if remaining <= 0 {
			return ctx.Err()
		}

		jitter := t.opts.Jitter(t.opts.MaxJitter)
		if err := t.opts.Sleep(ctx, remaining+jitter); err != nil {
			return err
		}
	}
}

type throttleBucket struct {
	mu                 sync.Mutex
	limit              int
	minConcurrency     int
	maxConcurrency     int
	inFlight           int
	waiters            []chan struct{}
	cooldownUntil      time.Time
	cooldownEpoch      uint64
	consecutive429     int
	consecutiveSuccess int
}

func (b *throttleBucket) remainingCooldown(now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cooldownUntil.After(now) {
		return b.cooldownUntil.Sub(now)
	}
	return 0
}

func (b *throttleBucket) extendCooldown(until time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if until.After(b.cooldownUntil) {
		b.cooldownUntil = until
	}
}

func (b *throttleBucket) acquire(ctx context.Context) (uint64, error) {
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}

		b.mu.Lock()
		if b.inFlight < b.limit {
			b.inFlight++
			epoch := b.cooldownEpoch
			b.mu.Unlock()
			return epoch, nil
		}
		ch := make(chan struct{}, 1)
		b.waiters = append(b.waiters, ch)
		b.mu.Unlock()

		select {
		case <-ch:
			if err := ctx.Err(); err != nil {
				b.wakeWaiters()
				return 0, err
			}
			// Re-check capacity in case limit dropped while we waited.
		case <-ctx.Done():
			if !b.removeWaiter(ch) {
				// Channel was already popped and signaled; forward wakeup to remaining waiters.
				b.wakeWaiters()
			}
			return 0, ctx.Err()
		}
	}
}

func (b *throttleBucket) removeWaiter(target chan struct{}) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, ch := range b.waiters {
		if ch == target {
			b.waiters = append(b.waiters[:i], b.waiters[i+1:]...)
			return true
		}
	}
	return false
}

func (b *throttleBucket) wakeWaiters() {
	b.mu.Lock()
	b.wakeWaitersLocked()
	b.mu.Unlock()
}

func (b *throttleBucket) release() {
	b.mu.Lock()
	b.inFlight--
	b.wakeWaitersLocked()
	b.mu.Unlock()
}

func (b *throttleBucket) wakeWaitersLocked() {
	woken := 0
	for b.inFlight+woken < b.limit && len(b.waiters) > 0 {
		ch := b.waiters[0]
		b.waiters = b.waiters[1:]
		select {
		case ch <- struct{}{}:
			woken++
		default:
		}
	}
}

func (b *throttleBucket) onThrottled(attemptEpoch uint64, now time.Time, retryAfter, initialBackoff, maxBackoff time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.consecutiveSuccess = 0

	// Halve concurrency at most once per throttling wave so N concurrent 429s
	// do not collapse the limit N times in one millisecond.
	if attemptEpoch == b.cooldownEpoch {
		b.cooldownEpoch++
		b.consecutive429++
		newLimit := b.limit / 2
		if newLimit < b.minConcurrency {
			newLimit = b.minConcurrency
		}
		b.limit = newLimit
	}

	delay := retryAfter
	if delay <= 0 {
		shift := b.consecutive429 - 1
		if shift < 0 {
			shift = 0
		}
		if shift > 6 {
			shift = 6
		}
		delay = initialBackoff << uint(shift)
		if delay > maxBackoff || delay <= 0 {
			delay = maxBackoff
		}
	}

	until := now.Add(delay)
	if until.After(b.cooldownUntil) {
		b.cooldownUntil = until
	}
}

func (b *throttleBucket) onSuccess(attemptEpoch uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if attemptEpoch < b.cooldownEpoch {
		return
	}

	b.consecutive429 = 0
	b.consecutiveSuccess++

	threshold := b.limit * 2
	if threshold < 2 {
		threshold = 2
	}
	if b.limit < b.maxConcurrency && b.consecutiveSuccess >= threshold {
		b.limit++
		b.consecutiveSuccess = 0
		b.wakeWaitersLocked()
	}
}

// parseRetryAfter supports both numeric delta-seconds and HTTP-date formats per RFC 9110.
func parseRetryAfter(val string, now time.Time) time.Duration {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(val, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(val); err == nil {
		d := t.Sub(now)
		if d > 0 {
			return d
		}
	}
	return 0
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func drainAndClose(body io.ReadCloser) {
	if body == nil || body == http.NoBody {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, maxDrainBodyBytes))
	_ = body.Close()
}
