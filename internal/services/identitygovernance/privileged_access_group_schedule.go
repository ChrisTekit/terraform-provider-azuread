// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package identitygovernance

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-azure-helpers/lang/pointer"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/stable"
	"github.com/hashicorp/go-azure-sdk/sdk/nullable"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/tf/pluginsdk"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/tf/validation"
	"github.com/hashicorp/terraform-provider-azuread/internal/sdk"
)

type PrivilegedAccessGroupScheduleModel struct {
	AssignmentType      string `tfschema:"assignment_type"`
	Duration            string `tfschema:"duration"`
	ExpirationDate      string `tfschema:"expiration_date"`
	GroupId             string `tfschema:"group_id"`
	Justification       string `tfschema:"justification"`
	PermanentAssignment bool   `tfschema:"permanent_assignment"`
	PrincipalId         string `tfschema:"principal_id"`
	StartDate           string `tfschema:"start_date"`
	Status              string `tfschema:"status"`
	TicketNumber        string `tfschema:"ticket_number"`
	TicketSystem        string `tfschema:"ticket_system"`
}

func privilegedAccessGroupScheduleArguments() map[string]*pluginsdk.Schema {
	return map[string]*pluginsdk.Schema{
		"group_id": {
			Description:      "The ID of the Group representing the scope of the assignment",
			Type:             pluginsdk.TypeString,
			Required:         true,
			ForceNew:         true,
			ValidateDiagFunc: validation.ValidateDiag(validation.IsUUID),
		},

		"principal_id": {
			Description:      "The ID of the Principal assigned to the schedule",
			Type:             pluginsdk.TypeString,
			Required:         true,
			ForceNew:         true,
			ValidateDiagFunc: validation.ValidateDiag(validation.IsUUID),
		},

		"assignment_type": {
			Description:      "The ID of the assignment to the group",
			Type:             pluginsdk.TypeString,
			Required:         true,
			ForceNew:         true,
			ValidateDiagFunc: validation.ValidateDiag(validation.StringInSlice(stable.PossibleValuesForPrivilegedAccessGroupRelationships(), false)),
		},

		"start_date": {
			Description:           "The date that this assignment starts, formatted as an RFC3339 date string in UTC (e.g. 2018-01-01T01:02:03Z)",
			Type:                  pluginsdk.TypeString,
			Optional:              true,
			Computed:              true,
			ValidateDiagFunc:      validation.ValidateDiag(validation.IsRFC3339Time),
			DiffSuppressOnRefresh: true,
			DiffSuppressFunc: func(k, old, new string, d *pluginsdk.ResourceData) bool {
				// Suppress diffs if the start date is in the past
				oldTime, err := time.Parse(time.RFC3339, old)
				if err == nil {
					return oldTime.Before(time.Now())
				}
				// Suppress diffs if the new date is within 5 minutes of the old date
				// Activation of a future start time is never exactly at the requested time
				newTime, err := time.Parse(time.RFC3339, new)
				if err == nil {
					return newTime.Before(oldTime.Add(5 * time.Minute))
				}
				return false
			},
		},

		"expiration_date": {
			Description:      "The date that this assignment expires, formatted as an RFC3339 date string in UTC (e.g. 2018-01-01T01:02:03Z)",
			Type:             pluginsdk.TypeString,
			Optional:         true,
			Computed:         true,
			ConflictsWith:    []string{"duration"},
			ValidateDiagFunc: validation.ValidateDiag(validation.IsRFC3339Time),
		},

		"duration": {
			Description:      "The duration of the assignment, formatted as an ISO8601 duration string (e.g. P3D for 3 days)",
			Type:             pluginsdk.TypeString,
			Optional:         true,
			ConflictsWith:    []string{"expiration_date"},
			ValidateDiagFunc: validation.ValidateDiag(validation.StringIsNotEmpty),
		},

		"permanent_assignment": {
			Description: "Is the assignment permanent",
			Type:        pluginsdk.TypeBool,
			Optional:    true,
			Computed:    true,
		},

		"justification": {
			Description:      "The justification for the assignment",
			Type:             pluginsdk.TypeString,
			Optional:         true,
			ValidateDiagFunc: validation.ValidateDiag(validation.StringIsNotEmpty),
		},

		"ticket_number": {
			Description:      "The ticket number authorising the assignment",
			Type:             pluginsdk.TypeString,
			Optional:         true,
			RequiredWith:     []string{"ticket_system"},
			ValidateDiagFunc: validation.ValidateDiag(validation.StringIsNotEmpty),
		},

		"ticket_system": {
			Description:      "The ticket system authorising the assignment",
			Type:             pluginsdk.TypeString,
			Optional:         true,
			RequiredWith:     []string{"ticket_number"},
			ValidateDiagFunc: validation.ValidateDiag(validation.StringIsNotEmpty),
		},
	}
}

func privilegedAccessGroupScheduleAttributes() map[string]*pluginsdk.Schema {
	return map[string]*pluginsdk.Schema{
		"status": {
			Description: "The status of the schedule",
			Type:        pluginsdk.TypeString,
			Computed:    true,
		},
	}
}

func buildScheduleRequest(model *PrivilegedAccessGroupScheduleModel, metadata *sdk.ResourceMetaData) (*stable.RequestSchedule, error) {
	schedule := stable.RequestSchedule{
		Expiration:    &stable.ExpirationPattern{},
		StartDateTime: nullable.NoZero(model.StartDate),
	}
	var startDate, expiryDate time.Time

	if model.StartDate != "" {
		var err error
		startDate, err = time.Parse(time.RFC3339, model.StartDate)
		if err != nil {
			return nil, fmt.Errorf("parsing %s: %+v", model.StartDate, err)
		}
	}

	expirationConfigured := isExpirationConfigured(model, metadata)

	switch {
	case expirationConfigured:
		var err error
		expiryDate, err = time.Parse(time.RFC3339, model.ExpirationDate)
		if err != nil {
			return nil, fmt.Errorf("parsing %s: %+v", model.ExpirationDate, err)
		}

		if model.StartDate != "" && expiryDate.Before(startDate.Add(5*time.Minute)) {
			return nil, fmt.Errorf("`expiration_date` must be at least 5 minutes after `start_date`")
		}

		if metadata.ResourceData.HasChange("expiration_date") && expiryDate.Before(time.Now().Add(5*time.Minute)) {
			return nil, fmt.Errorf("`expiration_date` must be at least 5 minutes in the future")
		}

		schedule.Expiration.EndDateTime = nullable.Value(model.ExpirationDate)
		schedule.Expiration.Type = pointer.To(stable.ExpirationPatternType_AfterDateTime)

	case model.Duration != "":
		schedule.Expiration.Duration = nullable.Value(model.Duration)
		schedule.Expiration.Type = pointer.To(stable.ExpirationPatternType_AfterDuration)

	case model.PermanentAssignment:
		schedule.Expiration.Type = pointer.To(stable.ExpirationPatternType_NoExpiration)

	default:
		return nil, fmt.Errorf("either `expiration_date` or `duration` must be set, or `permanent_assignment` must be true")
	}

	return &schedule, nil
}

const (
	schedulePollInitialDelay = 500 * time.Millisecond
	schedulePollMaxDelay     = 5 * time.Second
)

func isExpirationConfigured(model *PrivilegedAccessGroupScheduleModel, metadata *sdk.ResourceMetaData) bool {
	if model.ExpirationDate == "" {
		return false
	}
	if metadata != nil && metadata.ResourceData != nil {
		if rawCfg := metadata.ResourceData.GetRawConfig(); !rawCfg.IsNull() && rawCfg.Type().IsObjectType() {
			return !pluginsdk.IsExplicitlyNullInConfig(metadata.ResourceData, "expiration_date")
		}
	}
	return true
}

func isApprovalPendingScheduleRequestStatus(status string) bool {
	switch status {
	case PrivilegedAccessGroupScheduleRequestStatusPendingApproval,
		PrivilegedAccessGroupScheduleRequestStatusPendingAdminDecision:
		return true
	}
	return false
}

func isPendingScheduleRequestStatus(status string) bool {
	switch status {
	case PrivilegedAccessGroupScheduleRequestStatusGranted,
		PrivilegedAccessGroupScheduleRequestStatusPendingAdminDecision,
		PrivilegedAccessGroupScheduleRequestStatusPendingApproval,
		PrivilegedAccessGroupScheduleRequestStatusPendingProvisioning,
		PrivilegedAccessGroupScheduleRequestStatusPendingScheduleCreation:
		return true
	}
	return false
}

func isTerminalFailureScheduleRequestStatus(status string) bool {
	switch status {
	case PrivilegedAccessGroupScheduleRequestStatusFailed,
		PrivilegedAccessGroupScheduleRequestStatusDenied:
		return true
	}
	return false
}

func isRemovalScheduleRequestAction(action *stable.ScheduleRequestActions) bool {
	if action == nil {
		return false
	}
	switch *action {
	case stable.ScheduleRequestActions_AdminRemove,
		stable.ScheduleRequestActions_SelfDeactivate:
		return true
	}
	return false
}

func isInactiveScheduleStatus(status string) bool {
	switch status {
	case PrivilegedAccessGroupScheduleRequestStatusCanceled,
		PrivilegedAccessGroupScheduleRequestStatusDenied,
		PrivilegedAccessGroupScheduleRequestStatusFailed,
		PrivilegedAccessGroupScheduleRequestStatusRevoked:
		return true
	}
	return false
}

var iso8601DurationRe = regexp.MustCompile(`^P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$`)

// parseISO8601Duration parses standard ISO8601 duration strings used by PIM
// (e.g. "P30D", "P45D", "PT8H", "P1DT2H30M") into a Go time.Duration.
func parseISO8601Duration(s string) (time.Duration, bool) {
	if s == "" || s == "P" || s == "PT" {
		return 0, false
	}
	m := iso8601DurationRe.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	parsePart := func(idx int) int64 {
		if m[idx] == "" {
			return 0
		}
		v, _ := strconv.ParseInt(m[idx], 10, 64)
		return v
	}
	years := parsePart(1)
	months := parsePart(2)
	weeks := parsePart(3)
	days := parsePart(4)
	hours := parsePart(5)
	minutes := parsePart(6)
	seconds := parsePart(7)

	// Calendar years/months vary slightly in length; reject approximate comparison
	// when months or years are specified by falling back cleanly only for exact units.
	if years > 0 || months > 0 {
		totalDays := years*365 + months*30 + weeks*7 + days
		return time.Duration(totalDays)*24*time.Hour + time.Duration(hours)*time.Hour + time.Duration(minutes)*time.Minute + time.Duration(seconds)*time.Second, true
	}

	totalDays := weeks*7 + days
	return time.Duration(totalDays)*24*time.Hour + time.Duration(hours)*time.Hour + time.Duration(minutes)*time.Minute + time.Duration(seconds)*time.Second, true
}

func durationMatchesScheduleSpan(durationStr string, startStr, endStr string) bool {
	wantDur, ok := parseISO8601Duration(durationStr)
	if !ok || wantDur <= 0 {
		return endStr != ""
	}
	endTime, okEnd := parseGraphTimestamp(endStr)
	if !okEnd {
		return false
	}
	startTime, okStart := parseGraphTimestamp(startStr)
	if !okStart {
		startTime = time.Now().UTC()
	}
	actualSpan := endTime.Sub(startTime)
	diff := time.Duration(math.Abs(float64(actualSpan - wantDur)))
	// Allow 15 minutes tolerance for Graph activation/clock normalization (and 3 days for P*M/P*Y calendar variance).
	tolerance := 15 * time.Minute
	if strings.Contains(durationStr, "Y") || (strings.Contains(durationStr, "M") && !strings.Contains(strings.Split(durationStr, "T")[0], "D") && strings.Index(durationStr, "M") < strings.Index(durationStr+"T", "T")) {
		tolerance = 72 * time.Hour
	}
	return diff <= tolerance
}

// scheduleMatchesModel confirms that the retrieved schedule reflects the intended
// principal, group, access relationship, status, start date, and expiration pattern
// rather than merely existing or returning a stale pre-update version.
func scheduleMatchesModel(scheduleInfo *stable.RequestSchedule, groupId, principalId, accessId, status string, model PrivilegedAccessGroupScheduleModel, expirationConfigured, startDateCheck bool) bool {
	if !strings.EqualFold(groupId, model.GroupId) || !strings.EqualFold(principalId, model.PrincipalId) || accessId != model.AssignmentType {
		return false
	}
	if isInactiveScheduleStatus(status) {
		return false
	}
	if scheduleInfo == nil || scheduleInfo.Expiration == nil || scheduleInfo.Expiration.Type == nil {
		return false
	}

	if startDateCheck && model.StartDate != "" {
		wantStart, okWant := parseGraphTimestamp(model.StartDate)
		gotStart, okGot := parseGraphTimestamp(scheduleInfo.StartDateTime.GetOrZero())
		if okWant && wantStart.After(time.Now().Add(5*time.Minute)) {
			if !okGot || math.Abs(gotStart.Sub(wantStart).Minutes()) > 5 {
				return false
			}
		}
	}

	exp := scheduleInfo.Expiration
	switch {
	case expirationConfigured:
		if *exp.Type != stable.ExpirationPatternType_AfterDateTime {
			return false
		}
		return rfc3339TimesEqual(exp.EndDateTime.GetOrZero(), model.ExpirationDate)

	case model.Duration != "":
		if *exp.Type == stable.ExpirationPatternType_AfterDuration {
			return exp.Duration.GetOrZero() == model.Duration
		}
		if *exp.Type == stable.ExpirationPatternType_AfterDateTime {
			return durationMatchesScheduleSpan(model.Duration, scheduleInfo.StartDateTime.GetOrZero(), exp.EndDateTime.GetOrZero())
		}
		return false

	case model.PermanentAssignment:
		return *exp.Type == stable.ExpirationPatternType_NoExpiration
	}

	return true
}

func rfc3339TimesEqual(a, b string) bool {
	if a == b {
		return true
	}
	ta, errA := time.Parse(time.RFC3339Nano, a)
	tb, errB := time.Parse(time.RFC3339Nano, b)
	if errA != nil || errB != nil {
		return false
	}
	return ta.Equal(tb)
}

func parseGraphTimestamp(ts string) (time.Time, bool) {
	if ts == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// pickLatestAssignmentRequest returns the newest request by parsed createdDateTime
// across all pages rather than assuming server-side $orderby.
func pickLatestAssignmentRequest(requests []stable.PrivilegedAccessGroupAssignmentScheduleRequest) *stable.PrivilegedAccessGroupAssignmentScheduleRequest {
	if len(requests) == 0 {
		return nil
	}
	bestIdx := 0
	bestTime, bestValid := parseGraphTimestamp(requests[0].CreatedDateTime.GetOrZero())
	for i := 1; i < len(requests); i++ {
		t, valid := parseGraphTimestamp(requests[i].CreatedDateTime.GetOrZero())
		if valid && (!bestValid || t.After(bestTime)) {
			bestIdx = i
			bestTime = t
			bestValid = true
		}
	}
	chosen := requests[bestIdx]
	return &chosen
}

// pickLatestEligibilityRequest returns the newest request by parsed createdDateTime
// across all pages rather than assuming server-side $orderby.
func pickLatestEligibilityRequest(requests []stable.PrivilegedAccessGroupEligibilityScheduleRequest) *stable.PrivilegedAccessGroupEligibilityScheduleRequest {
	if len(requests) == 0 {
		return nil
	}
	bestIdx := 0
	bestTime, bestValid := parseGraphTimestamp(requests[0].CreatedDateTime.GetOrZero())
	for i := 1; i < len(requests); i++ {
		t, valid := parseGraphTimestamp(requests[i].CreatedDateTime.GetOrZero())
		if valid && (!bestValid || t.After(bestTime)) {
			bestIdx = i
			bestTime = t
			bestValid = true
		}
	}
	chosen := requests[bestIdx]
	return &chosen
}
