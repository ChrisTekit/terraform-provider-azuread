// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package common

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestThrottlingTransport_ExceedsNineShort429RetriesAndRewindsBody(t *testing.T) {
	var attempts atomic.Int32
	var lastBody atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		lastBody.Store(string(b))

		n := attempts.Add(1)
		if n <= 12 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"code":"UnknownError","message":"Too Many Requests"}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	var sleeps atomic.Int32
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex

	tr := NewThrottlingTransport(srv.Client().Transport, ThrottlingTransportOptions{
		MaxConcurrency: 4,
		MinConcurrency: 1,
		MaxJitter:      0,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
		Sleep: func(ctx context.Context, d time.Duration) error {
			sleeps.Add(1)
			mu.Lock()
			now = now.Add(d)
			mu.Unlock()
			return ctx.Err()
		},
	})

	payload := []byte(`{"action":"adminAssign"}`)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("creating request: %v", err)
	}
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(payload)), nil
	}

	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if got := attempts.Load(); got != 13 {
		t.Fatalf("expected 13 attempts (12x 429 + 1x 200), got %d", got)
	}
	if got := sleeps.Load(); got != 12 {
		t.Fatalf("expected 12 sleeps, got %d", got)
	}
	if got, _ := lastBody.Load().(string); got != string(payload) {
		t.Fatalf("expected body %q after rewind, got %q", string(payload), got)
	}
}

func TestThrottlingTransport_SharedCooldownAndBucketIsolation(t *testing.T) {
	var pimAttempts atomic.Int32
	var defaultAttempts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1.0/groups" {
			defaultAttempts.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		n := pimAttempts.Add(1)
		if n == 1 {
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tr := NewThrottlingTransport(srv.Client().Transport, ThrottlingTransportOptions{
		MaxConcurrency: 4,
		MinConcurrency: 1,
		MaxJitter:      0,
		// Real clock, short Retry-After test using custom Sleep that waits on a gate for PIM
	})

	// Seed a PIM cooldown via an explicit 429 using injectable clock/sleep to keep test instant.
	baseNow := time.Unix(1_700_000_000, 0)
	var nowMu sync.Mutex
	curNow := baseNow
	var pimSleeps atomic.Int32

	tr = NewThrottlingTransport(srv.Client().Transport, ThrottlingTransportOptions{
		MaxConcurrency: 4,
		MinConcurrency: 1,
		MaxJitter:      0,
		Now: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return curNow
		},
		Sleep: func(ctx context.Context, d time.Duration) error {
			pimSleeps.Add(1)
			nowMu.Lock()
			curNow = curNow.Add(d)
			nowMu.Unlock()
			return ctx.Err()
		},
	})

	// First PIM request gets 429 with Retry-After: 5, triggers AIMD halve 4 -> 2, sleeps, succeeds.
	req1, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/abc", nil)
	resp1, err := tr.RoundTrip(req1)
	if err != nil {
		t.Fatalf("req1 failed: %v", err)
	}
	resp1.Body.Close()
	if tr.BucketLimit("pim_group_schedules") != 2 {
		t.Fatalf("expected pim_group_schedules limit halved to 2, got %d", tr.BucketLimit("pim_group_schedules"))
	}
	if tr.BucketLimit("graph_default") != 4 {
		t.Fatalf("expected graph_default limit untouched at 4, got %d", tr.BucketLimit("graph_default"))
	}

	// Unrelated Graph call does not see PIM throttling.
	reqDefault, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/v1.0/groups", nil)
	respDefault, err := tr.RoundTrip(reqDefault)
	if err != nil {
		t.Fatalf("default req failed: %v", err)
	}
	respDefault.Body.Close()
	if defaultAttempts.Load() != 1 {
		t.Fatalf("expected 1 default attempt, got %d", defaultAttempts.Load())
	}

	// Consecutive successes recover AIMD limit back up.
	for i := 0; i < 12; i++ {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/"+strconv.Itoa(i), nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("recovery req %d failed: %v", i, err)
		}
		resp.Body.Close()
	}
	if tr.BucketLimit("pim_group_schedules") <= 2 {
		t.Fatalf("expected pim_group_schedules limit to recover above 2, got %d", tr.BucketLimit("pim_group_schedules"))
	}
}

func TestThrottlingTransport_ContextCancellationUnblocksWaiters(t *testing.T) {
	gate := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-gate
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tr := NewThrottlingTransport(srv.Client().Transport, ThrottlingTransportOptions{
		MaxConcurrency: 1,
		MinConcurrency: 1,
		MaxJitter:      0,
	})

	done1 := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/v1.0/policies/roleManagementPolicyAssignments", nil)
		resp, err := tr.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
		}
		done1 <- err
	}()

	// Wait briefly until first request holds the single slot.
	time.Sleep(30 * time.Millisecond)

	ctx2, cancel2 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel2()
	req2, _ := http.NewRequestWithContext(ctx2, http.MethodGet, srv.URL+"/v1.0/policies/roleManagementPolicyAssignments", nil)
	if _, err := tr.RoundTrip(req2); err == nil {
		t.Fatalf("expected context deadline error for waiter")
	}

	close(gate)
	if err := <-done1; err != nil {
		t.Fatalf("first request failed: %v", err)
	}

	// Ensure slot was properly released and a third request succeeds immediately.
	req3, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/v1.0/policies/roleManagementPolicyAssignments", nil)
	resp3, err := tr.RoundTrip(req3)
	if err != nil {
		t.Fatalf("third request failed: %v", err)
	}
	resp3.Body.Close()
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)

	if d := parseRetryAfter("15", now); d != 15*time.Second {
		t.Fatalf("expected 15s, got %v", d)
	}
	if d := parseRetryAfter(now.Add(25*time.Second).Format(http.TimeFormat), now); d != 25*time.Second {
		t.Fatalf("expected 25s from HTTP-date, got %v", d)
	}
	if d := parseRetryAfter("0", now); d != 0 {
		t.Fatalf("expected 0 for 0, got %v", d)
	}
	if d := parseRetryAfter("invalid", now); d != 0 {
		t.Fatalf("expected 0 for invalid, got %v", d)
	}
}

type rotatingMockAuthorizer struct {
	calls atomic.Int32
}

func (a *rotatingMockAuthorizer) Token(_ context.Context, _ *http.Request) (*oauth2.Token, error) {
	n := a.calls.Add(1)
	return &oauth2.Token{
		AccessToken: fmt.Sprintf("tok-%d", n),
		TokenType:   "Bearer",
	}, nil
}

func (a *rotatingMockAuthorizer) AuxiliaryTokens(_ context.Context, _ *http.Request) ([]*oauth2.Token, error) {
	return nil, nil
}

// Regression test for H5: cancelling waiter 1 right as capacity is freed must never strand waiter 2.
func TestThrottlingTransport_TwoWaitersCancelFirstNeverStrandsSecond(t *testing.T) {
	holderStarted := make(chan struct{})
	releaseHolder := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1.0/policies/roleManagementPolicyAssignments/holder" {
			close(holderStarted)
			<-releaseHolder
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tr := NewThrottlingTransport(srv.Client().Transport, ThrottlingTransportOptions{
		MaxConcurrency: 1,
		MinConcurrency: 1,
		MaxJitter:      0,
	})

	// Verify L2: custom transport intentionally hides CloseIdleConnections from retryablehttp.
	if _, ok := interface{}(tr).(interface{ CloseIdleConnections() }); ok {
		t.Fatalf("ThrottlingTransport must not expose CloseIdleConnections to per-request retryablehttp clients")
	}

	holderDone := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/v1.0/policies/roleManagementPolicyAssignments/holder", nil)
		resp, err := tr.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
		}
		holderDone <- err
	}()
	<-holderStarted

	// Queue waiter 1 and waiter 2 deterministically.
	ctx1, cancel1 := context.WithCancel(context.Background())
	w1Done := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx1, http.MethodGet, srv.URL+"/v1.0/policies/roleManagementPolicyAssignments/w1", nil)
		resp, err := tr.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
		}
		w1Done <- err
	}()

	// Wait until waiter 1 is queued.
	b := tr.bucket("pim_role_policies")
	waitForWaiters := func(want int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			b.mu.Lock()
			n := len(b.waiters)
			b.mu.Unlock()
			if n == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %d bucket waiters (actual=%d)", want, n)
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitForWaiters(1)

	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	w2Done := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx2, http.MethodGet, srv.URL+"/v1.0/policies/roleManagementPolicyAssignments/w2", nil)
		resp, err := tr.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
		}
		w2Done <- err
	}()

	waitForWaiters(2)

	// Cancel waiter 1 and release holder simultaneously; waiter 2 MUST complete cleanly.
	cancel1()
	close(releaseHolder)

	if err := <-holderDone; err != nil {
		t.Fatalf("holder failed: %v", err)
	}
	<-w1Done // either Canceled or OK depending on race, both valid
	if err := <-w2Done; err != nil {
		t.Fatalf("waiter 2 was stranded after waiter 1 cancellation: %v", err)
	}
}

// Regression test for M1 + M6: 500s do not advance AIMD recovery, and 429 retries refresh Authorization.
func TestThrottlingTransport_ReauthorizesOn429AndDoesNotRecoverOn500(t *testing.T) {
	var seenAuth []string
	var mu sync.Mutex
	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenAuth = append(seenAuth, r.Header.Get("Authorization"))
		mu.Unlock()

		n := calls.Add(1)
		switch {
		case n == 1:
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		case n == 2:
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	now := time.Unix(1_700_000_000, 0)
	var nowMu sync.Mutex
	authMock := &rotatingMockAuthorizer{}

	tr := NewThrottlingTransport(srv.Client().Transport, ThrottlingTransportOptions{
		MaxConcurrency: 4,
		MinConcurrency: 1,
		MaxJitter:      0,
		Authorizer:     authMock,
		Now: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		},
		Sleep: func(ctx context.Context, d time.Duration) error {
			nowMu.Lock()
			now = now.Add(d)
			nowMu.Unlock()
			return ctx.Err()
		},
	})

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/a", nil)
	req.Header.Set("Authorization", "Bearer initial-tok")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("429 retry failed: %v", err)
	}
	resp.Body.Close()

	mu.Lock()
	if len(seenAuth) != 2 || seenAuth[0] != "Bearer initial-tok" || seenAuth[1] != "Bearer tok-1" {
		t.Fatalf("expected Authorization header refresh on retry, saw %v", seenAuth)
	}
	mu.Unlock()

	if tr.BucketLimit("pim_group_schedules") != 2 {
		t.Fatalf("expected limit halved to 2 after 429, got %d", tr.BucketLimit("pim_group_schedules"))
	}

	// Send 10 HTTP 500s: must NOT recover AIMD concurrency limit.
	for i := 0; i < 10; i++ {
		r500, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/err", nil)
		resp500, err := tr.RoundTrip(r500)
		if err != nil {
			t.Fatalf("500 call failed: %v", err)
		}
		resp500.Body.Close()
	}
	if tr.BucketLimit("pim_group_schedules") != 2 {
		t.Fatalf("HTTP 500 must not advance AIMD recovery; got limit %d", tr.BucketLimit("pim_group_schedules"))
	}
}

type trackingCloser struct {
	io.Reader
	closed atomic.Bool
}

func (c *trackingCloser) Close() error {
	c.closed.Store(true)
	return nil
}

// Regression test for Astra M7, Opus M5, Astra L2:
// - Separate buckets prevent a 300s Retry-After on applications from stalling users.
// - HTTP 503 does not impose a bucket-wide cooldown.
// - Canceled request before dispatch closes its request body.
func TestThrottlingTransport_BucketIsolationCappedCooldownAndBodyClose(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.0/applications/app1/owners":
			w.Header().Set("Retry-After", "300")
			w.WriteHeader(http.StatusTooManyRequests)
		case "/v1.0/policies/roleManagementPolicyAssignments":
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	tr := NewThrottlingTransport(srv.Client().Transport, ThrottlingTransportOptions{
		MaxConcurrency: 4,
		MinConcurrency: 1,
		MaxBackoff:     5 * time.Second,
		MaxJitter:      0,
		Sleep: func(ctx context.Context, d time.Duration) error {
			return ctx.Err()
		},
	})

	// 429 with Retry-After=300 on applications (graph_default) must NOT block pim_group_schedules,
	// and its shared bucket cooldown must be capped at MaxBackoff (5s).
	reqApp, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/v1.0/applications/app1/owners", io.NopCloser(strings.NewReader("body")))
	reqApp.GetBody = nil
	respApp, err := tr.RoundTrip(reqApp)
	if err != nil {
		t.Fatalf("app req failed: %v", err)
	}
	respApp.Body.Close()

	reqPIM, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/s1", nil)
	respPIM, err := tr.RoundTrip(reqPIM)
	if err != nil || respPIM.StatusCode != http.StatusOK {
		t.Fatalf("pim_group_schedules bucket stalled by graph_default 429: resp=%v err=%v", respPIM, err)
	}
	respPIM.Body.Close()

	if rem := tr.bucket("graph_default").remainingCooldown(time.Now()); rem > 6*time.Second {
		t.Fatalf("expected shared cooldown capped at MaxBackoff (5s), got %v", rem)
	}

	// HTTP 503 with Retry-After=120 on PIM policy bucket must not set a bucket-wide cooldown.
	req503, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/v1.0/policies/roleManagementPolicyAssignments", nil)
	resp503, err := tr.RoundTrip(req503)
	if err != nil || resp503.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 passthrough, got resp=%v err=%v", resp503, err)
	}
	resp503.Body.Close()
	if rem := tr.bucket("pim_role_policies").remainingCooldown(time.Now()); rem > 0 {
		t.Fatalf("expected 503 not to set bucket-wide cooldown, got %v", rem)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	body := &trackingCloser{Reader: strings.NewReader("payload")}
	reqCanceled, _ := http.NewRequestWithContext(canceledCtx, http.MethodPost, srv.URL+"/v1.0/applications/app1/owners", body)
	if _, err := tr.RoundTrip(reqCanceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if !body.closed.Load() {
		t.Fatalf("expected unowned req.Body to be closed on early exit before dispatch")
	}
}

func TestThrottlingTransport_LocalRetryAfterSleepAndDeadlineFastFail(t *testing.T) {
	t.Run("sleeps full Retry-After locally while capping shared cooldown at MaxBackoff", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if attempts.Add(1) == 1 {
				w.Header().Set("Retry-After", "45")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		var mu sync.Mutex
		var sleeps []time.Duration
		tr := NewThrottlingTransport(srv.Client().Transport, ThrottlingTransportOptions{
			MaxConcurrency: 4,
			MinConcurrency: 1,
			MaxBackoff:     5 * time.Second,
			MaxJitter:      0,
			Sleep: func(ctx context.Context, d time.Duration) error {
				mu.Lock()
				sleeps = append(sleeps, d)
				mu.Unlock()
				return ctx.Err()
			},
		})

		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/s1", nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 after retry, got %d", resp.StatusCode)
		}
		if attempts.Load() != 2 {
			t.Fatalf("expected 2 attempts, got %d", attempts.Load())
		}

		// Shared bucket cooldown must remain capped at MaxBackoff (5s), never 45s.
		if rem := tr.bucket("pim_group_schedules").remainingCooldown(time.Now()); rem > 6*time.Second {
			t.Fatalf("expected shared cooldown <= 5s, got %v", rem)
		}

		// Local sleep must honor the full 45s Retry-After (not just the excess).
		mu.Lock()
		defer mu.Unlock()
		foundFullRetryAfter := false
		for _, d := range sleeps {
			if d == 45*time.Second {
				foundFullRetryAfter = true
				break
			}
		}
		if !foundFullRetryAfter {
			t.Fatalf("expected a local sleep of exactly 45s for Retry-After=45, got sleeps=%v", sleeps)
		}
	})

	t.Run("returns 429 immediately when Retry-After exceeds remaining context deadline", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.Header().Set("Retry-After", "1800")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"code":"TooManyRequests"}}`))
		}))
		defer srv.Close()

		var sleepCalled atomic.Bool
		tr := NewThrottlingTransport(srv.Client().Transport, ThrottlingTransportOptions{
			MaxConcurrency: 4,
			MinConcurrency: 1,
			MaxBackoff:     5 * time.Second,
			MaxJitter:      0,
			Sleep: func(ctx context.Context, d time.Duration) error {
				sleepCalled.Store(true)
				return sleepWithContext(ctx, d)
			},
		})

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/s1", nil)
		start := time.Now()
		resp, err := tr.RoundTrip(req)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("expected immediate 429 response, got error: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429, got %d", resp.StatusCode)
		}
		if attempts.Load() != 1 {
			t.Fatalf("expected 1 attempt without retry, got %d", attempts.Load())
		}
		if sleepCalled.Load() {
			t.Fatalf("expected no sleep when Retry-After exceeds ctx deadline")
		}
		if elapsed > 1*time.Second {
			t.Fatalf("expected fast return, took %v", elapsed)
		}
		body, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(body), "TooManyRequests") {
			t.Fatalf("expected original 429 body intact, got %q", string(body))
		}
	})
}

func TestThrottlingTransport_BucketClassificationAndSleepWithContext(t *testing.T) {
	defaults := DefaultThrottlingTransportOptions()
	if defaults.MaxConcurrency <= 0 || defaults.MinConcurrency <= 0 || defaults.MaxBackoff <= 0 {
		t.Fatalf("unexpected default options: %+v", defaults)
	}

	cases := []struct {
		path string
		want string
	}{
		{"/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules", "pim_group_schedules"},
		{"/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests", "pim_group_schedules"},
		{"/v1.0/policies/roleManagementPolicyAssignments", "pim_role_policies"},
		{"/v1.0/policies/roleManagementPolicies/Group_1_2", "pim_role_policies"},
		{"/beta/groups/g1/members", "graph_default"},
		{"/v1.0/servicePrincipals/sp1/appRoleAssignedTo", "graph_default"},
	}
	for _, tc := range cases {
		req, _ := http.NewRequest(http.MethodGet, "https://graph.microsoft.com"+tc.path, nil)
		if got := bucketForRequest(req); got != tc.want {
			t.Errorf("bucketForRequest(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
	if got := bucketForRequest(nil); got != "graph_default" {
		t.Errorf("bucketForRequest(nil) = %q, want graph_default", got)
	}

	if err := sleepWithContext(context.Background(), 0); err != nil {
		t.Fatalf("sleepWithContext(0) unexpected err: %v", err)
	}
	if err := sleepWithContext(context.Background(), 5*time.Millisecond); err != nil {
		t.Fatalf("sleepWithContext(5ms) unexpected err: %v", err)
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepWithContext(canceledCtx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}
