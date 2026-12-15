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

	"github.com/hashicorp/go-azure-sdk/sdk/auth"
)

const (
	defaultMaxConcurrency = 10
	defaultMinConcurrency = 1
	defaultInitialBackoff = 1 * time.Second
	defaultMaxBackoff     = 60 * time.Second
	defaultMaxJitter      = 250 * time.Millisecond
	maxDrainBodyBytes     = 1 << 20 // 1 MiB
	max429RetryAttempts   = 30
)

// ThrottlingTransportOptions configures a ThrottlingTransport.
type ThrottlingTransportOptions struct {
	MaxConcurrency int
	MinConcurrency int
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
	MaxJitter      time.Duration

	// Authorizer, when set, refreshes the Authorization header on retried 429
	// attempts so long cooldown waits do not reuse an expired bearer token.
	Authorizer auth.Authorizer

	// Now, Sleep, and Jitter are optional hooks for deterministic testing.
	Now    func() time.Time
	Sleep  func(ctx context.Context, d time.Duration) error
	Jitter func(max time.Duration) time.Duration
}

// ThrottlingTransport coordinates HTTP 429 cooldowns, jitter, and adaptive AIMD
// concurrency across all Microsoft Graph clients sharing a provider instance.
//
// It intentionally does NOT implement CloseIdleConnections so per-request
// retryablehttp clients cannot tear down idle HTTP/2 connections shared by
// other clients.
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

// bucketForRequest isolates Graph workloads so throttling or a long Retry-After
// in one backend service does not stall unrelated traffic.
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
	case strings.Contains(p, "/rolemanagement/directory/"), strings.Contains(p, "/directoryroles"):
		return "directory_roles"
	case strings.Contains(p, "/serviceprincipals"):
		return "service_principals"
	case strings.Contains(p, "/applications"):
		return "applications"
	case strings.Contains(p, "/groups"):
		return "groups"
	case strings.Contains(p, "/users"):
		return "users"
	default:
		return "graph_default"
	}
}

func closeBodyIfPresent(body io.ReadCloser) {
	if body != nil && body != http.NoBody {
		_ = body.Close()
	}
}

// RoundTrip executes req with shared cooldowns, AIMD concurrency gating, and
// deadline-bounded 429 retry handling for rewindable requests.
func (t *ThrottlingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	b := t.bucket(bucketForRequest(req))
	rewindable := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
	origBodyDispatched := false
	defer func() {
		if !origBodyDispatched {
			closeBodyIfPresent(req.Body)
		}
	}()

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
		if attempt > 0 {
			if req.GetBody != nil {
				body, bodyErr := req.GetBody()
				if bodyErr != nil {
					b.release()
					return nil, bodyErr
				}
				attemptReq.Body = body
			}
			if t.opts.Authorizer != nil {
				if authErr := auth.SetAuthHeader(ctx, attemptReq, t.opts.Authorizer); authErr != nil {
					if attemptReq.Body != req.Body {
						closeBodyIfPresent(attemptReq.Body)
					}
					b.release()
					return nil, authErr
				}
			}
		} else {
			origBodyDispatched = true
		}

		resp, err := t.base.RoundTrip(attemptReq)
		if err != nil {
			b.release()
			return resp, err
		}

		// Publish throttling/recovery state BEFORE releasing the concurrency slot
		// so queued waiters immediately observe updated cooldowns and limits.
		if resp.StatusCode == http.StatusTooManyRequests {
			retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"), t.opts.Now())
			sharedDelay := retryAfter
			if sharedDelay > t.opts.MaxBackoff {
				sharedDelay = t.opts.MaxBackoff
			}
			b.onThrottledAndRelease(epoch, t.opts.Now(), sharedDelay, t.opts.InitialBackoff, t.opts.MaxBackoff)

			if !rewindable || attempt >= max429RetryAttempts {
				return resp, nil
			}

			drainAndClose(resp.Body)

			// If the server explicitly requested a Retry-After longer than the
			// capped bucket cooldown, honor the extra wait locally on this request
			// without stalling sibling traffic for the excess duration.
			if retryAfter > t.opts.MaxBackoff {
				extra := retryAfter - t.opts.MaxBackoff
				if err := t.opts.Sleep(ctx, extra); err != nil {
					return nil, err
				}
			}
			continue
		}

		if resp.StatusCode == http.StatusServiceUnavailable {
			// Let the caller / SDK retryablehttp handle per-request 503 backoff
			// without imposing a bucket-wide stall on unrelated requests.
			b.release()
			return resp, nil
		}

		if isAIMDSuccessStatus(resp.StatusCode) {
			b.onSuccessAndRelease(epoch)
		} else {
			b.release()
		}
		return resp, nil
	}
}

func isAIMDSuccessStatus(statusCode int) bool {
	return (statusCode >= 200 && statusCode < 400) || statusCode == http.StatusNotFound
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
	waiters            []chan uint64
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

// acquire reserves one concurrency slot, transferring ownership atomically on
// wake so a cancelled waiter can never strand another queued waiter.
func (b *throttleBucket) acquire(ctx context.Context) (uint64, error) {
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
	ch := make(chan uint64, 1)
	b.waiters = append(b.waiters, ch)
	b.mu.Unlock()

	select {
	case epoch := <-ch:
		// Ownership of the slot (inFlight++) was already transferred to us.
		if err := ctx.Err(); err != nil {
			b.release()
			return 0, err
		}
		return epoch, nil
	case <-ctx.Done():
		if !b.removeWaiter(ch) {
			// Our waiter was already popped and granted a slot; drain & release it.
			<-ch
			b.release()
		}
		return 0, ctx.Err()
	}
}

func (b *throttleBucket) removeWaiter(target chan uint64) bool {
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

func (b *throttleBucket) release() {
	b.mu.Lock()
	b.inFlight--
	b.wakeWaitersLocked()
	b.mu.Unlock()
}

// wakeWaitersLocked atomically reserves capacity (inFlight++) for each woken
// waiter before sending on its channel.
func (b *throttleBucket) wakeWaitersLocked() {
	for b.inFlight < b.limit && len(b.waiters) > 0 {
		ch := b.waiters[0]
		b.waiters = b.waiters[1:]
		b.inFlight++
		ch <- b.cooldownEpoch
	}
}

func (b *throttleBucket) onThrottledAndRelease(attemptEpoch uint64, now time.Time, retryAfter, initialBackoff, maxBackoff time.Duration) {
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

	b.inFlight--
	b.wakeWaitersLocked()
}

func (b *throttleBucket) onSuccessAndRelease(attemptEpoch uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if attemptEpoch >= b.cooldownEpoch {
		b.consecutive429 = 0
		b.consecutiveSuccess++

		threshold := b.limit * 2
		if threshold < 2 {
			threshold = 2
		}
		if b.limit < b.maxConcurrency && b.consecutiveSuccess >= threshold {
			b.limit++
			b.consecutiveSuccess = 0
		}
	}

	b.inFlight--
	b.wakeWaitersLocked()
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
