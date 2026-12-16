// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package consistency

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

type customTerminalErr struct {
	code string
}

func (e customTerminalErr) Error() string { return "terminal: " + e.code }

func TestWaitUntil_ImmediateAndRetrySuccess(t *testing.T) {
	t.Run("immediate hit makes exactly 1 call", func(t *testing.T) {
		calls := 0
		err := WaitUntil(context.Background(), 5*time.Millisecond, 20*time.Millisecond, func(context.Context) (*bool, error) {
			calls++
			ok := true
			return &ok, nil
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if calls != 1 {
			t.Fatalf("expected 1 call, got %d", calls)
		}
	})

	t.Run("retries nil and false until true", func(t *testing.T) {
		calls := 0
		err := WaitUntil(context.Background(), 2*time.Millisecond, 5*time.Millisecond, func(context.Context) (*bool, error) {
			calls++
			if calls == 1 {
				return nil, nil
			}
			ok := calls >= 3
			return &ok, nil
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if calls != 3 {
			t.Fatalf("expected 3 calls, got %d", calls)
		}
	})
}

func TestWaitUntilConsecutive_FlapResetErrorWrapAndCancel(t *testing.T) {
	t.Run("flapping resets consecutive streak", func(t *testing.T) {
		// Sequence: true, false (resets streak), true, true -> completes on call 4.
		seq := []bool{true, false, true, true, true}
		calls := 0
		err := WaitUntilConsecutive(context.Background(), 2*time.Millisecond, 5*time.Millisecond, 2, func(context.Context) (*bool, error) {
			v := seq[calls]
			calls++
			return &v, nil
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if calls != 4 {
			t.Fatalf("expected 4 calls (true, false, true, true), got %d", calls)
		}
	})

	t.Run("propagates wrapped typed errors untouched for errors.As", func(t *testing.T) {
		sentinel := fmt.Errorf("outer: %w", customTerminalErr{code: "Denied"})
		err := WaitUntil(context.Background(), 2*time.Millisecond, 5*time.Millisecond, func(context.Context) (*bool, error) {
			return nil, sentinel
		})
		var target customTerminalErr
		if !errors.As(err, &target) || target.code != "Denied" {
			t.Fatalf("expected errors.As(customTerminalErr{Denied}), got %v", err)
		}
	})

	t.Run("stops promptly on context cancellation", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
		defer cancel()
		err := WaitUntilConsecutive(ctx, 50*time.Millisecond, 100*time.Millisecond, 2, func(context.Context) (*bool, error) {
			ok := false
			return &ok, nil
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded, got %v", err)
		}
	})
}
