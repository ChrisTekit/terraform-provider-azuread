// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package identitygovernance

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-azure-helpers/lang/pointer"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/stable"
	"github.com/hashicorp/go-azure-sdk/sdk/nullable"
	"github.com/hashicorp/go-azure-sdk/sdk/odata"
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
			DiffSuppressFunc: func(k, old, new string, d *pluginsdk.ResourceData) bool {
				return rfc3339TimesEqual(old, new)
			},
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
	case PrivilegedAccessGroupScheduleRequestStatusPendingAdminDecision,
		PrivilegedAccessGroupScheduleRequestStatusPendingApproval,
		PrivilegedAccessGroupScheduleRequestStatusPendingProvisioning,
		PrivilegedAccessGroupScheduleRequestStatusPendingScheduleCreation:
		return true
	}
	return false
}

// terminalScheduleRequestError marks a confirmed terminal failure (Failed,
// Denied, Canceled, Revoked) of a submitted PIM schedule request so Update can
// safely restore the prior active schedule ID instead of leaving a failed target ID.
type terminalScheduleRequestError struct {
	requestID string
	status    string
}

func (e terminalScheduleRequestError) Error() string {
	return fmt.Sprintf("schedule request %s transitioned to terminal state %q", e.requestID, e.status)
}

func isTerminalScheduleRequestError(err error) bool {
	var target terminalScheduleRequestError
	return errors.As(err, &target)
}

const recentGrantedRetainWindow = 10 * time.Minute

var errActiveScheduleFound = errors.New("active schedule still present")

// shouldRetainRequestWithoutSchedule reports whether a resource whose live
// schedule GET returned 404 should remain in Terraform state based on its latest
// request. Expired schedules, removals, and stale provisioned/granted requests
// whose schedule vanished are marked gone so access drift is never masked.
func shouldRetainRequestWithoutSchedule(status string, action *stable.ScheduleRequestActions, createdDateTime string, scheduleInfo *stable.RequestSchedule, now time.Time) bool {
	if isRemovalScheduleRequestAction(action) {
		return false
	}
	if isScheduleExpired(scheduleInfo, now) {
		return false
	}
	if isPendingScheduleRequestStatus(status) {
		return true
	}
	if status == PrivilegedAccessGroupScheduleRequestStatusGranted {
		if scheduleInfo != nil {
			if startTime, ok := parseGraphTimestamp(scheduleInfo.StartDateTime.GetOrZero()); ok && startTime.After(now) {
				return true
			}
		}
		if created, ok := parseGraphTimestamp(createdDateTime); ok && now.Sub(created) < recentGrantedRetainWindow {
			return true
		}
		return false
	}
	if status == PrivilegedAccessGroupScheduleRequestStatusScheduleCreated {
		if scheduleInfo == nil {
			return false
		}
		startTime, ok := parseGraphTimestamp(scheduleInfo.StartDateTime.GetOrZero())
		return ok && startTime.After(now)
	}
	return false
}

// isRemovalNotFoundError returns true ONLY when a 400 Bad Request from
// adminRemove explicitly indicates that the assignment/schedule does not exist
// (never matching policy errors such as ActiveDurationTooShort).
func isRemovalNotFoundError(o *odata.OData, err error) bool {
	if o != nil && o.Error != nil && o.Error.Code != nil {
		code := strings.ToLower(strings.TrimSpace(*o.Error.Code))
		switch code {
		case "roleassignmentdoesnotexist",
			"roleeligibilitydoesnotexist",
			"resourcenotfound",
			"notfound",
			"schedulenotfound",
			"subjectnotfound",
			"directoryobjectnotfound":
			return true
		case "activedurationtooshort":
			return false
		}
	}
	if err != nil {
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "activedurationtooshort") {
			return false
		}
		for _, tok := range []string{"roleassignmentdoesnotexist", "roleeligibilitydoesnotexist", "schedulenotfound"} {
			if strings.Contains(msg, tok) {
				return true
			}
		}
	}
	return false
}

func isConfirmedScheduleRequestStatus(status string) bool {
	switch status {
	case PrivilegedAccessGroupScheduleRequestStatusProvisioned,
		PrivilegedAccessGroupScheduleRequestStatusGranted,
		PrivilegedAccessGroupScheduleRequestStatusScheduleCreated:
		return true
	}
	return false
}

func isProvisionedScheduleRequestStatus(status string) bool {
	switch status {
	case PrivilegedAccessGroupScheduleRequestStatusProvisioned,
		PrivilegedAccessGroupScheduleRequestStatusGranted:
		return true
	}
	return false
}

func isTerminalFailureScheduleRequestStatus(status string) bool {
	switch status {
	case PrivilegedAccessGroupScheduleRequestStatusFailed,
		PrivilegedAccessGroupScheduleRequestStatusDenied,
		PrivilegedAccessGroupScheduleRequestStatusCanceled,
		PrivilegedAccessGroupScheduleRequestStatusRevoked:
		return true
	}
	return false
}

// isTerminalFailureRemovalRequestStatus checks terminal failures for adminRemove
// requests, where "Revoked" indicates successful revocation rather than failure.
func isTerminalFailureRemovalRequestStatus(status string) bool {
	switch status {
	case PrivilegedAccessGroupScheduleRequestStatusFailed,
		PrivilegedAccessGroupScheduleRequestStatusDenied,
		PrivilegedAccessGroupScheduleRequestStatusCanceled:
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

type iso8601CalendarDuration struct {
	years   int
	months  int
	days    int
	timeDur time.Duration
}

// parseISO8601CalendarDuration parses standard ISO8601 duration strings used by
// PIM (e.g. "P1Y", "P6M", "P30D", "PT8H", "P1DT2H30M") with exact calendar
// components. Returns ok=false on empty, zero, or unrecognized inputs (fail closed).
func parseISO8601CalendarDuration(s string) (iso8601CalendarDuration, bool) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" || s == "P" || s == "PT" {
		return iso8601CalendarDuration{}, false
	}
	m := iso8601DurationRe.FindStringSubmatch(s)
	if m == nil {
		return iso8601CalendarDuration{}, false
	}
	parsePart := func(idx int) (int64, bool) {
		if m[idx] == "" {
			return 0, true
		}
		v, err := strconv.ParseInt(m[idx], 10, 64)
		if err != nil || v < 0 {
			return 0, false
		}
		return v, true
	}
	years, ok1 := parsePart(1)
	months, ok2 := parsePart(2)
	weeks, ok3 := parsePart(3)
	days, ok4 := parsePart(4)
	hours, ok5 := parsePart(5)
	minutes, ok6 := parsePart(6)
	seconds, ok7 := parsePart(7)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 {
		return iso8601CalendarDuration{}, false
	}
	totalDays := int(weeks*7 + days)
	timeDur := time.Duration(hours)*time.Hour + time.Duration(minutes)*time.Minute + time.Duration(seconds)*time.Second
	if years == 0 && months == 0 && totalDays == 0 && timeDur == 0 {
		return iso8601CalendarDuration{}, false
	}
	return iso8601CalendarDuration{
		years:   int(years),
		months:  int(months),
		days:    totalDays,
		timeDur: timeDur,
	}, true
}

func iso8601ScheduleDurationsEqual(a, b string) bool {
	if strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b)) {
		return true
	}
	da, okA := parseISO8601CalendarDuration(a)
	db, okB := parseISO8601CalendarDuration(b)
	if !okA || !okB {
		return false
	}
	if da.years != db.years || da.months != db.months {
		return false
	}
	return time.Duration(da.days)*24*time.Hour+da.timeDur == time.Duration(db.days)*24*time.Hour+db.timeDur
}

func durationMatchesScheduleSpan(durationStr string, startStr, endStr string) bool {
	want, ok := parseISO8601CalendarDuration(durationStr)
	if !ok {
		return false
	}
	startTime, okStart := parseGraphTimestamp(startStr)
	endTime, okEnd := parseGraphTimestamp(endStr)
	if !okStart || !okEnd {
		return false
	}
	tolerance := 1 * time.Minute
	if want.years > 0 || want.months > 0 {
		tolerance = 2 * time.Hour
	}

	absDiff := func(expected time.Time) time.Duration {
		d := endTime.Sub(expected)
		if d < 0 {
			return -d
		}
		return d
	}

	// Accept exact calendar arithmetic (AddDate) or .NET/XML fixed 30-day month / 365-day year calculation.
	calendarExpected := startTime.AddDate(want.years, want.months, want.days).Add(want.timeDur)
	if absDiff(calendarExpected) <= tolerance {
		return true
	}
	if want.years > 0 || want.months > 0 {
		fixedDays := want.years*365 + want.months*30 + want.days
		fixedExpected := startTime.Add(time.Duration(fixedDays)*24*time.Hour + want.timeDur)
		if absDiff(fixedExpected) <= tolerance {
			return true
		}
	}
	return false
}

func isScheduleExpired(scheduleInfo *stable.RequestSchedule, now time.Time) bool {
	if scheduleInfo == nil || scheduleInfo.Expiration == nil || scheduleInfo.Expiration.Type == nil {
		return false
	}
	if *scheduleInfo.Expiration.Type != stable.ExpirationPatternType_AfterDateTime {
		return false
	}
	endTime, ok := parseGraphTimestamp(scheduleInfo.Expiration.EndDateTime.GetOrZero())
	return ok && !endTime.After(now)
}

// isScheduleModelComplete reports whether a Graph schedule object carries all
// identity, relationship, and expiration fields needed to safely populate
// Terraform state (preventing partial projected responses from clearing ForceNew
// attributes).
func isScheduleModelComplete(id, groupId, principalId, accessId string, scheduleInfo *stable.RequestSchedule) bool {
	return id != "" && groupId != "" && principalId != "" && accessId != "" && scheduleInfo != nil && scheduleInfo.Expiration != nil
}

// scheduleMatchesModel confirms that the retrieved schedule reflects the intended
// principal, group, access relationship, status, start date, and expiration pattern
// rather than merely existing or returning a stale pre-update version.
func scheduleMatchesModel(scheduleInfo *stable.RequestSchedule, groupId, principalId, accessId, status string, model PrivilegedAccessGroupScheduleModel, expirationConfigured, startDateCheck bool) bool {
	if !strings.EqualFold(groupId, model.GroupId) || !strings.EqualFold(principalId, model.PrincipalId) || accessId != model.AssignmentType {
		return false
	}
	if isInactiveScheduleStatus(status) || isPendingScheduleRequestStatus(status) {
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
			return iso8601ScheduleDurationsEqual(exp.Duration.GetOrZero(), model.Duration)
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
