// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package common

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
