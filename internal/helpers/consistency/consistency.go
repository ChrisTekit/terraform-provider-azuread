// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package consistency

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/tf/pluginsdk"
)

type ChangeFunc func(ctx context.Context) (*bool, error)

func WaitForDeletion(ctx context.Context, f ChangeFunc) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		return errors.New("context has no deadline")
	}

	timeout := time.Until(deadline)
	_, err := (&pluginsdk.StateChangeConf{ //nolint:staticcheck
		Pending:                   []string{"Waiting"},
		Target:                    []string{"Deleted"},
		Timeout:                   timeout,
		MinTimeout:                5 * time.Second,
		ContinuousTargetOccurence: 5,
		Refresh: func() (interface{}, string, error) {
			exists, err := f(ctx)
			if err != nil {
				return nil, "Error", fmt.Errorf("retrieving resource: %+v", err)
			}
			if exists == nil {
				return nil, "Error", fmt.Errorf("retrieving resource: exists was nil")
			}
			if *exists {
				return "stub", "Waiting", nil
			}
			return "stub", "Deleted", nil
		},
	}).WaitForStateContext(ctx)

	return err
}

func WaitForUpdate(ctx context.Context, f ChangeFunc) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		return errors.New("context has no deadline")
	}

	_, err := WaitForUpdateWithTimeout(ctx, time.Until(deadline), f)
	return err
}

func WaitForUpdateWithTimeout(ctx context.Context, timeout time.Duration, f ChangeFunc) (bool, error) {
	res, err := (&pluginsdk.StateChangeConf{ //nolint:staticcheck
		Pending:                   []string{"Waiting"},
		Target:                    []string{"Done"},
		Timeout:                   timeout,
		MinTimeout:                5 * time.Second,
		ContinuousTargetOccurence: 5,
		Refresh: func() (interface{}, string, error) {
			updated, err := f(ctx)
			if err != nil {
				return nil, "Error", fmt.Errorf("retrieving resource: %+v", err)
			}
			if updated == nil {
				return nil, "Error", fmt.Errorf("retrieving resource: updated was nil")
			}
			if *updated {
				return true, "Done", nil
			}
			return false, "Waiting", nil
		},
	}).WaitForStateContext(ctx)

	if res == nil {
		return false, err
	}
	return res.(bool), err
}

func WaitForUpdateDelayStart(ctx context.Context, delay time.Duration, f ChangeFunc) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		return errors.New("context has no deadline")
	}

	_, err := WaitForUpdateWithTimeoutDelayStart(ctx, time.Until(deadline), delay, f)
	return err
}

func WaitForUpdateWithTimeoutDelayStart(ctx context.Context, timeout, delay time.Duration, f ChangeFunc) (bool, error) {
	res, err := (&pluginsdk.StateChangeConf{ //nolint:staticcheck
		Delay:                     delay,
		Pending:                   []string{"Waiting"},
		Target:                    []string{"Done"},
		Timeout:                   timeout,
		MinTimeout:                5 * time.Second,
		ContinuousTargetOccurence: 5,
		Refresh: func() (interface{}, string, error) {
			updated, err := f(ctx)
			if err != nil {
				return nil, "Error", fmt.Errorf("retrieving resource: %+v", err)
			}
			if updated == nil {
				return nil, "Error", fmt.Errorf("retrieving resource: updated was nil")
			}
			if *updated {
				return true, "Done", nil
			}
			return false, "Waiting", nil
		},
	}).WaitForStateContext(ctx)

	if res == nil {
		return false, err
	}
	return res.(bool), err
}

// WaitUntil invokes f immediately and repeats with bounded exponential backoff
// until f returns (true, nil), returns a non-nil error, or ctx is done.
// Unlike WaitForUpdate, it does not enforce 5 consecutive 5-second polls when
// the caller verifies the exact target state directly.
func WaitUntil(ctx context.Context, initialDelay, maxDelay time.Duration, f ChangeFunc) error {
	return WaitUntilConsecutive(ctx, initialDelay, maxDelay, 1, f)
}

// WaitUntilConsecutive invokes f immediately and repeats with bounded backoff
// until f returns (true, nil) for `consecutive` polls in a row. When f flaps
// back to false, the consecutive counter resets.
func WaitUntilConsecutive(ctx context.Context, initialDelay, maxDelay time.Duration, consecutive int, f ChangeFunc) error {
	if initialDelay <= 0 {
		initialDelay = 500 * time.Millisecond
	}
	if maxDelay < initialDelay {
		maxDelay = initialDelay
	}
	if consecutive < 1 {
		consecutive = 1
	}

	delay := initialDelay
	hits := 0
	for {
		done, err := f(ctx)
		if err != nil {
			return err
		}
		if done != nil && *done {
			hits++
			if hits >= consecutive {
				return nil
			}
			// Use short confirmation spacing between consecutive target observations.
			delay = initialDelay
		} else {
			hits = 0
		}

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}

		if hits == 0 {
			delay *= 2
			if delay > maxDelay {
				delay = maxDelay
			}
		}
	}
}
