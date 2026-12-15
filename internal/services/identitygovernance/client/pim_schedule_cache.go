// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"time"

	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/stable"
	"github.com/hashicorp/terraform-provider-azuread/internal/common"
)

const defaultPIMScheduleCacheTTL = common.DefaultReadCacheTTL

// PrincipalScheduleCache aliases common.ReadCache for PIM schedule collections.
type PrincipalScheduleCache[T any] = common.ReadCache[T]

// NewPrincipalScheduleCache creates a new PrincipalScheduleCache with the given TTL.
func NewPrincipalScheduleCache[T any](ttl time.Duration) *PrincipalScheduleCache[T] {
	return common.NewReadCache[T](ttl)
}

// AssignmentScheduleCache is the typed cache for active PIM for Groups assignment schedules.
type AssignmentScheduleCache = PrincipalScheduleCache[stable.PrivilegedAccessGroupAssignmentSchedule]

// EligibilityScheduleCache is the typed cache for PIM for Groups eligibility schedules.
type EligibilityScheduleCache = PrincipalScheduleCache[stable.PrivilegedAccessGroupEligibilitySchedule]
