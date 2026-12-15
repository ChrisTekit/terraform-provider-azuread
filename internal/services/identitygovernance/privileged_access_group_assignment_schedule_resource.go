// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package identitygovernance

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/go-azure-helpers/lang/pointer"
	"github.com/hashicorp/go-azure-helpers/lang/response"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/stable"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/identitygovernance/stable/privilegedaccessgroupassignmentschedule"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/identitygovernance/stable/privilegedaccessgroupassignmentschedulerequest"
	"github.com/hashicorp/go-azure-sdk/sdk/nullable"
	"github.com/hashicorp/go-azure-sdk/sdk/odata"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/consistency"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/tf/pluginsdk"
	"github.com/hashicorp/terraform-provider-azuread/internal/sdk"
	"github.com/hashicorp/terraform-provider-azuread/internal/services/identitygovernance/parse"
)

type assignmentScheduleHandoffKey struct{}

type assignmentScheduleHandoff struct {
	Schedule *stable.PrivilegedAccessGroupAssignmentSchedule
	Request  *stable.PrivilegedAccessGroupAssignmentScheduleRequest
}

var _ sdk.ResourceWithUpdate = PrivilegedAccessGroupAssignmentScheduleResource{}

type PrivilegedAccessGroupAssignmentScheduleResource struct{}

func (r PrivilegedAccessGroupAssignmentScheduleResource) IDValidationFunc() pluginsdk.SchemaValidateFunc {
	return parse.ValidatePrivilegedAccessGroupScheduleID
}

func (r PrivilegedAccessGroupAssignmentScheduleResource) ResourceType() string {
	return "azuread_privileged_access_group_assignment_schedule"
}

func (r PrivilegedAccessGroupAssignmentScheduleResource) ModelObject() interface{} {
	return &PrivilegedAccessGroupScheduleModel{}
}

func (r PrivilegedAccessGroupAssignmentScheduleResource) Arguments() map[string]*pluginsdk.Schema {
	return privilegedAccessGroupScheduleArguments()
}

func (r PrivilegedAccessGroupAssignmentScheduleResource) Attributes() map[string]*pluginsdk.Schema {
	return privilegedAccessGroupScheduleAttributes()
}

func (r PrivilegedAccessGroupAssignmentScheduleResource) Create() sdk.ResourceFunc {
	return sdk.ResourceFunc{
		Timeout: 5 * time.Minute,
		Func: func(ctx context.Context, metadata sdk.ResourceMetaData) error {
			client := metadata.Client.IdentityGovernance.PrivilegedAccessGroupAssignmentScheduleRequestClient
			scheduleClient := metadata.Client.IdentityGovernance.PrivilegedAccessGroupAssignmentScheduleClient
			cache := metadata.Client.IdentityGovernance.AssignmentScheduleCache

			var model PrivilegedAccessGroupScheduleModel
			if err := metadata.Decode(&model); err != nil {
				return fmt.Errorf("decoding: %+v", err)
			}

			cache.Invalidate(model.PrincipalId)
			defer cache.Invalidate(model.PrincipalId)

			schedule, err := buildScheduleRequest(&model, &metadata)
			if err != nil {
				return err
			}

			properties := stable.PrivilegedAccessGroupAssignmentScheduleRequest{
				AccessId:      stable.PrivilegedAccessGroupRelationships(model.AssignmentType),
				PrincipalId:   nullable.Value(model.PrincipalId),
				GroupId:       nullable.Value(model.GroupId),
				Action:        pointer.To(stable.ScheduleRequestActions_AdminAssign),
				Justification: nullable.NoZero(model.Justification),
				ScheduleInfo:  schedule,
			}

			if model.TicketNumber != "" || model.TicketSystem != "" {
				properties.TicketInfo = &stable.TicketInfo{
					TicketNumber: nullable.NoZero(model.TicketNumber),
					TicketSystem: nullable.NoZero(model.TicketSystem),
				}
			}

			resp, err := client.CreatePrivilegedAccessGroupAssignmentScheduleRequest(ctx, properties, privilegedaccessgroupassignmentschedulerequest.DefaultCreatePrivilegedAccessGroupAssignmentScheduleRequestOperationOptions())
			if err != nil {
				return fmt.Errorf("creating assignment schedule request: %v", err)
			}

			request := resp.Model
			if request == nil {
				return fmt.Errorf("creating assignment schedule request: model was nil")
			}
			if request.Id == nil || *request.Id == "" {
				return fmt.Errorf("creating assignment schedule request: ID returned for request is nil/empty")
			}

			if isTerminalFailureScheduleRequestStatus(pointer.From(request.Status)) {
				return fmt.Errorf("creating assignment schedule request: request is in a terminal failure state (%s)", pointer.From(request.Status))
			}

			resourceId, err := parse.ParsePrivilegedAccessGroupScheduleID(request.TargetScheduleId.GetOrZero())
			if err != nil {
				return err
			}

			metadata.SetID(resourceId)

			// If the request is waiting on approval, the target schedule will not exist yet.
			if isApprovalPendingScheduleRequestStatus(pointer.From(request.Status)) {
				metadata.SetOperationValue(assignmentScheduleHandoffKey{}, &assignmentScheduleHandoff{
					Request: request,
				})
				return nil
			}

			expirationConfigured := isExpirationConfigured(&model, &metadata)
			id := stable.NewIdentityGovernancePrivilegedAccessGroupAssignmentScheduleID(resourceId.ID())
			var verifiedSchedule *stable.PrivilegedAccessGroupAssignmentSchedule
			if err = consistency.WaitUntil(ctx, schedulePollInitialDelay, schedulePollMaxDelay, func(ctx context.Context) (*bool, error) {
				getResp, err := scheduleClient.GetPrivilegedAccessGroupAssignmentSchedule(ctx, id, privilegedaccessgroupassignmentschedule.DefaultGetPrivilegedAccessGroupAssignmentScheduleOperationOptions())
				if err != nil {
					if response.WasNotFound(getResp.HttpResponse) {
						return pointer.To(false), nil
					}
					return nil, fmt.Errorf("waiting for creation of %s: %+v", id, err)
				}
				if getResp.Model == nil {
					return pointer.To(false), nil
				}
				if !scheduleMatchesModel(&getResp.Model.ScheduleInfo, getResp.Model.GroupId.GetOrZero(), getResp.Model.PrincipalId.GetOrZero(), string(getResp.Model.AccessId), model, expirationConfigured) {
					return pointer.To(false), nil
				}
				verifiedSchedule = getResp.Model
				return pointer.To(true), nil
			}); err != nil {
				return fmt.Errorf("retrieving %s: %+v", id, err)
			}

			metadata.SetOperationValue(assignmentScheduleHandoffKey{}, &assignmentScheduleHandoff{
				Schedule: verifiedSchedule,
				Request:  request,
			})

			return nil
		},
	}
}

func (r PrivilegedAccessGroupAssignmentScheduleResource) Read() sdk.ResourceFunc {
	return sdk.ResourceFunc{
		Timeout: 5 * time.Minute,
		Func: func(ctx context.Context, metadata sdk.ResourceMetaData) error {
			scheduleClient := metadata.Client.IdentityGovernance.PrivilegedAccessGroupAssignmentScheduleClient
			requestsClient := metadata.Client.IdentityGovernance.PrivilegedAccessGroupAssignmentScheduleRequestClient
			cache := metadata.Client.IdentityGovernance.AssignmentScheduleCache

			resourceId, err := parse.ParsePrivilegedAccessGroupScheduleID(metadata.ResourceData.Id())
			if err != nil {
				return err
			}

			var model PrivilegedAccessGroupScheduleModel
			if err = metadata.Decode(&model); err != nil {
				return fmt.Errorf("decoding: %+v", err)
			}

			var schedule *stable.PrivilegedAccessGroupAssignmentSchedule
			var request *stable.PrivilegedAccessGroupAssignmentScheduleRequest
			fromHandoff := false

			if handedOff, ok := metadata.ConsumeOperationValue(assignmentScheduleHandoffKey{}); ok {
				if h, ok := handedOff.(*assignmentScheduleHandoff); ok && h != nil {
					schedule = h.Schedule
					request = h.Request
					fromHandoff = true
				}
			}

			isImport := model.PrincipalId == ""
			id := stable.NewIdentityGovernancePrivilegedAccessGroupAssignmentScheduleID(resourceId.ID())

			if !fromHandoff {
				if !isImport && cache != nil {
					cached, found, err := cache.Get(ctx, model.PrincipalId, resourceId.ID(), func(ctx context.Context) (map[string]stable.PrivilegedAccessGroupAssignmentSchedule, error) {
						return listAssignmentSchedulesByPrincipal(ctx, scheduleClient, model.PrincipalId)
					})
					if err != nil {
						return fmt.Errorf("listing assignment schedules for principal %q: %+v", model.PrincipalId, err)
					}
					if found {
						c := cached
						schedule = &c
					}
				}

				// Confirm directly on import or unexpected absence from the cached principal listing.
				if schedule == nil {
					scheduleResp, err := scheduleClient.GetPrivilegedAccessGroupAssignmentSchedule(ctx, id, privilegedaccessgroupassignmentschedule.DefaultGetPrivilegedAccessGroupAssignmentScheduleOperationOptions())
					if err != nil && !response.WasNotFound(scheduleResp.HttpResponse) {
						return fmt.Errorf("retrieving %s: %+v", id, err)
					}
					schedule = scheduleResp.Model
				}

				// Only query assignmentScheduleRequests when:
				//   - the schedule was not found (distinguish pending approval from revoked/expired),
				//   - importing (populate request-only audit fields), or
				//   - duration is configured (in case Graph resolved duration to endDateTime on schedule).
				if schedule == nil || isImport || model.Duration != "" {
					requests, err := listAssignmentRequestsForSchedule(ctx, requestsClient, resourceId.GroupId, resourceId.ID())
					if err != nil {
						return fmt.Errorf("listing requests: %v", err)
					}
					request = pickLatestAssignmentRequest(requests)
				}
			}

			if schedule == nil {
				if request == nil || isRemovalScheduleRequestAction(request.Action) || !isPendingScheduleRequestStatus(pointer.From(request.Status)) {
					return metadata.MarkAsGone(resourceId)
				}
			}

			encodeAssignmentScheduleModel(&model, schedule, request)
			return metadata.Encode(&model)
		},
	}
}

func (r PrivilegedAccessGroupAssignmentScheduleResource) Update() sdk.ResourceFunc {
	return sdk.ResourceFunc{
		Timeout: 5 * time.Minute,
		Func: func(ctx context.Context, metadata sdk.ResourceMetaData) error {
			client := metadata.Client.IdentityGovernance.PrivilegedAccessGroupAssignmentScheduleRequestClient
			scheduleClient := metadata.Client.IdentityGovernance.PrivilegedAccessGroupAssignmentScheduleClient
			cache := metadata.Client.IdentityGovernance.AssignmentScheduleCache

			resourceId, err := parse.ParsePrivilegedAccessGroupScheduleID(metadata.ResourceData.Id())
			if err != nil {
				return err
			}

			var model PrivilegedAccessGroupScheduleModel
			if err = metadata.Decode(&model); err != nil {
				return fmt.Errorf("decoding: %+v", err)
			}

			cache.Invalidate(model.PrincipalId)
			defer cache.Invalidate(model.PrincipalId)

			schedule, err := buildScheduleRequest(&model, &metadata)
			if err != nil {
				return err
			}

			properties := stable.PrivilegedAccessGroupAssignmentScheduleRequest{
				AccessId:      stable.PrivilegedAccessGroupRelationships(resourceId.Relationship),
				PrincipalId:   nullable.Value(model.PrincipalId),
				GroupId:       nullable.Value(resourceId.GroupId),
				Action:        pointer.To(stable.ScheduleRequestActions_AdminUpdate),
				Justification: nullable.NoZero(model.Justification),
				ScheduleInfo:  schedule,
			}

			if model.TicketNumber != "" || model.TicketSystem != "" {
				properties.TicketInfo = &stable.TicketInfo{
					TicketNumber: nullable.NoZero(model.TicketNumber),
					TicketSystem: nullable.NoZero(model.TicketSystem),
				}
			}

			resp, err := client.CreatePrivilegedAccessGroupAssignmentScheduleRequest(ctx, properties, privilegedaccessgroupassignmentschedulerequest.DefaultCreatePrivilegedAccessGroupAssignmentScheduleRequestOperationOptions())
			if err != nil {
				return fmt.Errorf("creating updated assignment schedule request: %v", err)
			}

			request := resp.Model
			if request == nil {
				return fmt.Errorf("creating updated assignment schedule request: model was nil")
			}
			if request.Id == nil || *request.Id == "" {
				return fmt.Errorf("creating updated assignment schedule request: ID returned for request is nil/empty")
			}

			if isTerminalFailureScheduleRequestStatus(pointer.From(request.Status)) {
				return fmt.Errorf("creating updated assignment schedule request: request is in a terminal failure state (%s)", pointer.From(request.Status))
			}

			newResourceId, err := parse.ParsePrivilegedAccessGroupScheduleID(request.TargetScheduleId.GetOrZero())
			if err != nil {
				return err
			}

			metadata.SetID(newResourceId)

			expirationConfigured := isExpirationConfigured(&model, &metadata)
			id := stable.NewIdentityGovernancePrivilegedAccessGroupAssignmentScheduleID(newResourceId.ID())
			var verifiedSchedule *stable.PrivilegedAccessGroupAssignmentSchedule
			if err = consistency.WaitUntil(ctx, schedulePollInitialDelay, schedulePollMaxDelay, func(ctx context.Context) (*bool, error) {
				getResp, err := scheduleClient.GetPrivilegedAccessGroupAssignmentSchedule(ctx, id, privilegedaccessgroupassignmentschedule.DefaultGetPrivilegedAccessGroupAssignmentScheduleOperationOptions())
				if err != nil {
					if response.WasNotFound(getResp.HttpResponse) {
						return pointer.To(false), nil
					}
					return nil, fmt.Errorf("waiting for update of %s: %+v", id, err)
				}
				if getResp.Model == nil {
					return pointer.To(false), nil
				}
				if !scheduleMatchesModel(&getResp.Model.ScheduleInfo, getResp.Model.GroupId.GetOrZero(), getResp.Model.PrincipalId.GetOrZero(), string(getResp.Model.AccessId), model, expirationConfigured) {
					return pointer.To(false), nil
				}
				verifiedSchedule = getResp.Model
				return pointer.To(true), nil
			}); err != nil {
				return fmt.Errorf("retrieving %s: %+v", id, err)
			}

			metadata.SetOperationValue(assignmentScheduleHandoffKey{}, &assignmentScheduleHandoff{
				Schedule: verifiedSchedule,
				Request:  request,
			})

			return nil
		},
	}
}

func (r PrivilegedAccessGroupAssignmentScheduleResource) Delete() sdk.ResourceFunc {
	return sdk.ResourceFunc{
		Timeout: 5 * time.Minute,
		Func: func(ctx context.Context, metadata sdk.ResourceMetaData) error {
			client := metadata.Client.IdentityGovernance.PrivilegedAccessGroupAssignmentScheduleRequestClient
			cache := metadata.Client.IdentityGovernance.AssignmentScheduleCache

			resourceId, err := parse.ParsePrivilegedAccessGroupScheduleID(metadata.ResourceData.Id())
			if err != nil {
				return err
			}

			var model PrivilegedAccessGroupScheduleModel
			if err = metadata.Decode(&model); err != nil {
				return fmt.Errorf("decoding: %+v", err)
			}

			cache.Invalidate(model.PrincipalId)
			defer cache.Invalidate(model.PrincipalId)

			switch model.Status {
			case PrivilegedAccessGroupScheduleRequestStatusDenied,
				PrivilegedAccessGroupScheduleRequestStatusFailed,
				PrivilegedAccessGroupScheduleRequestStatusGranted,
				PrivilegedAccessGroupScheduleRequestStatusPendingAdminDecision,
				PrivilegedAccessGroupScheduleRequestStatusPendingApproval,
				PrivilegedAccessGroupScheduleRequestStatusPendingProvisioning,
				PrivilegedAccessGroupScheduleRequestStatusPendingScheduleCreation:
				requests, listErr := listAssignmentRequestsForSchedule(ctx, client, resourceId.GroupId, resourceId.ID())
				if listErr != nil {
					return fmt.Errorf("listing requests for cancellation of %s: %v", resourceId.ID(), listErr)
				}
				latest := pickLatestAssignmentRequest(requests)
				if latest == nil || latest.Id == nil || *latest.Id == "" {
					return metadata.MarkAsGone(resourceId)
				}
				return cancelAssignmentRequest(ctx, metadata, client, stable.NewIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequestID(*latest.Id))
			case PrivilegedAccessGroupScheduleRequestStatusProvisioned,
				PrivilegedAccessGroupScheduleRequestStatusScheduleCreated:
				return revokeAssignmentRequest(ctx, metadata, client, *resourceId, model)
			case PrivilegedAccessGroupScheduleRequestStatusCanceled,
				PrivilegedAccessGroupScheduleRequestStatusRevoked:
				return metadata.MarkAsGone(resourceId)
			}

			return fmt.Errorf("unable to destroy due to unknown status: %s", model.Status)
		},
	}
}

func listAssignmentSchedulesByPrincipal(ctx context.Context, client *privilegedaccessgroupassignmentschedule.PrivilegedAccessGroupAssignmentScheduleClient, principalId string) (map[string]stable.PrivilegedAccessGroupAssignmentSchedule, error) {
	options := privilegedaccessgroupassignmentschedule.ListPrivilegedAccessGroupAssignmentSchedulesOperationOptions{
		Filter: pointer.To(fmt.Sprintf("principalId eq '%s'", odata.EscapeSingleQuote(principalId))),
	}
	resp, err := client.ListPrivilegedAccessGroupAssignmentSchedules(ctx, options)
	if err != nil {
		return nil, err
	}
	out := make(map[string]stable.PrivilegedAccessGroupAssignmentSchedule)
	if resp.Model != nil {
		for _, item := range *resp.Model {
			if item.Id != nil && *item.Id != "" {
				out[*item.Id] = item
			}
		}
	}
	return out, nil
}

func listAssignmentRequestsForSchedule(ctx context.Context, client *privilegedaccessgroupassignmentschedulerequest.PrivilegedAccessGroupAssignmentScheduleRequestClient, groupId, targetScheduleId string) ([]stable.PrivilegedAccessGroupAssignmentScheduleRequest, error) {
	options := privilegedaccessgroupassignmentschedulerequest.ListPrivilegedAccessGroupAssignmentScheduleRequestsOperationOptions{
		Filter: pointer.To(fmt.Sprintf("groupId eq '%s' and targetScheduleId eq '%s'", odata.EscapeSingleQuote(groupId), odata.EscapeSingleQuote(targetScheduleId))),
		OrderBy: pointer.To(odata.OrderBy{
			Field:     "createdDateTime",
			Direction: odata.Descending,
		}),
	}
	resp, err := client.ListPrivilegedAccessGroupAssignmentScheduleRequests(ctx, options)
	if err != nil {
		return nil, err
	}
	if resp.Model == nil {
		return nil, nil
	}
	return *resp.Model, nil
}

func encodeAssignmentScheduleModel(model *PrivilegedAccessGroupScheduleModel, schedule *stable.PrivilegedAccessGroupAssignmentSchedule, request *stable.PrivilegedAccessGroupAssignmentScheduleRequest) {
	var scheduleInfo *stable.RequestSchedule

	if schedule != nil {
		scheduleInfo = &schedule.ScheduleInfo
		model.AssignmentType = string(schedule.AccessId)
		model.GroupId = schedule.GroupId.GetOrZero()
		model.PrincipalId = schedule.PrincipalId.GetOrZero()
		model.Status = schedule.Status.GetOrZero()
	}

	if request != nil {
		if schedule == nil {
			scheduleInfo = request.ScheduleInfo
			model.AssignmentType = string(request.AccessId)
			model.GroupId = request.GroupId.GetOrZero()
			model.PrincipalId = request.PrincipalId.GetOrZero()
			model.Status = pointer.From(request.Status)
		}
		if j := request.Justification.GetOrZero(); j != "" {
			model.Justification = j
		}
		if ticketInfo := request.TicketInfo; ticketInfo != nil {
			if tn := ticketInfo.TicketNumber.GetOrZero(); tn != "" {
				model.TicketNumber = tn
			}
			if ts := ticketInfo.TicketSystem.GetOrZero(); ts != "" {
				model.TicketSystem = ts
			}
		}
	}

	if scheduleInfo != nil {
		model.StartDate = scheduleInfo.StartDateTime.GetOrZero()

		if expiration := scheduleInfo.Expiration; expiration != nil {
			model.Duration = expiration.Duration.GetOrZero()
			model.ExpirationDate = expiration.EndDateTime.GetOrZero()

			if expiration.Type != nil {
				model.PermanentAssignment = *expiration.Type == stable.ExpirationPatternType_NoExpiration
			}
		}
	}

	// Preserve original ISO duration from request if Graph converted schedule expiration to afterDateTime.
	if model.Duration == "" && request != nil && request.ScheduleInfo != nil && request.ScheduleInfo.Expiration != nil {
		if d := request.ScheduleInfo.Expiration.Duration.GetOrZero(); d != "" {
			model.Duration = d
		}
	}
}

func cancelAssignmentRequest(ctx context.Context, metadata sdk.ResourceMetaData, client *privilegedaccessgroupassignmentschedulerequest.PrivilegedAccessGroupAssignmentScheduleRequestClient, id stable.IdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequestId) error {
	if resp, err := client.CancelPrivilegedAccessGroupAssignmentScheduleRequest(ctx, id, privilegedaccessgroupassignmentschedulerequest.DefaultCancelPrivilegedAccessGroupAssignmentScheduleRequestOperationOptions()); err != nil {
		if response.WasNotFound(resp.HttpResponse) {
			return metadata.MarkAsGone(id)
		}

		return fmt.Errorf("canceling %s: %v", id, err)
	}

	return nil
}

func revokeAssignmentRequest(ctx context.Context, metadata sdk.ResourceMetaData, client *privilegedaccessgroupassignmentschedulerequest.PrivilegedAccessGroupAssignmentScheduleRequestClient, id parse.PrivilegedAccessGroupScheduleId, model PrivilegedAccessGroupScheduleModel) error {
	request := stable.PrivilegedAccessGroupAssignmentScheduleRequest{
		AccessId:    stable.PrivilegedAccessGroupRelationships(id.Relationship),
		PrincipalId: nullable.Value(model.PrincipalId),
		GroupId:     nullable.Value(id.GroupId),
		Action:      pointer.To(stable.ScheduleRequestActions_AdminRemove),
	}

	if resp, err := client.CreatePrivilegedAccessGroupAssignmentScheduleRequest(ctx, request, privilegedaccessgroupassignmentschedulerequest.DefaultCreatePrivilegedAccessGroupAssignmentScheduleRequestOperationOptions()); err != nil {
		if response.WasNotFound(resp.HttpResponse) {
			return metadata.MarkAsGone(&id)
		}

		return fmt.Errorf("creating schedule removal request: %v", err)
	}

	return nil
}
