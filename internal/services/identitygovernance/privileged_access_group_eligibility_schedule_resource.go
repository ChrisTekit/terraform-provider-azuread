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
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/identitygovernance/stable/privilegedaccessgroupeligibilityschedule"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/identitygovernance/stable/privilegedaccessgroupeligibilityschedulerequest"
	"github.com/hashicorp/go-azure-sdk/sdk/nullable"
	"github.com/hashicorp/go-azure-sdk/sdk/odata"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/consistency"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/tf/pluginsdk"
	"github.com/hashicorp/terraform-provider-azuread/internal/sdk"
	"github.com/hashicorp/terraform-provider-azuread/internal/services/identitygovernance/parse"
)

type eligibilityScheduleHandoffKey struct{}

type eligibilityScheduleHandoff struct {
	Schedule *stable.PrivilegedAccessGroupEligibilitySchedule
	Request  *stable.PrivilegedAccessGroupEligibilityScheduleRequest
}

var _ sdk.ResourceWithUpdate = PrivilegedAccessGroupEligibilityScheduleResource{}

type PrivilegedAccessGroupEligibilityScheduleResource struct{}

func (r PrivilegedAccessGroupEligibilityScheduleResource) IDValidationFunc() pluginsdk.SchemaValidateFunc {
	return parse.ValidatePrivilegedAccessGroupScheduleID
}

func (r PrivilegedAccessGroupEligibilityScheduleResource) ResourceType() string {
	return "azuread_privileged_access_group_eligibility_schedule"
}

func (r PrivilegedAccessGroupEligibilityScheduleResource) ModelObject() interface{} {
	return &PrivilegedAccessGroupScheduleModel{}
}

func (r PrivilegedAccessGroupEligibilityScheduleResource) Arguments() map[string]*pluginsdk.Schema {
	return privilegedAccessGroupScheduleArguments()
}

func (r PrivilegedAccessGroupEligibilityScheduleResource) Attributes() map[string]*pluginsdk.Schema {
	return privilegedAccessGroupScheduleAttributes()
}

func (r PrivilegedAccessGroupEligibilityScheduleResource) Create() sdk.ResourceFunc {
	return sdk.ResourceFunc{
		Timeout: 5 * time.Minute,
		Func: func(ctx context.Context, metadata sdk.ResourceMetaData) error {
			client := metadata.Client.IdentityGovernance.PrivilegedAccessGroupEligibilityScheduleRequestClient
			scheduleClient := metadata.Client.IdentityGovernance.PrivilegedAccessGroupEligibilityScheduleClient
			cache := metadata.Client.IdentityGovernance.EligibilityScheduleCache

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

			properties := stable.PrivilegedAccessGroupEligibilityScheduleRequest{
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

			resp, err := client.CreatePrivilegedAccessGroupEligibilityScheduleRequest(ctx, properties, privilegedaccessgroupeligibilityschedulerequest.DefaultCreatePrivilegedAccessGroupEligibilityScheduleRequestOperationOptions())
			if err != nil {
				return fmt.Errorf("creating eligibility schedule request: %v", err)
			}

			request := resp.Model
			if request == nil {
				return fmt.Errorf("creating eligibility schedule request: model was nil")
			}
			if request.Id == nil || *request.Id == "" {
				return fmt.Errorf("creating eligibility schedule request: ID returned for request is nil/empty")
			}

			if isTerminalFailureScheduleRequestStatus(pointer.From(request.Status)) {
				return fmt.Errorf("creating eligibility schedule request: request is in a terminal failure state (%s)", pointer.From(request.Status))
			}

			resourceId, err := parse.ParsePrivilegedAccessGroupScheduleID(request.TargetScheduleId.GetOrZero())
			if err != nil {
				return err
			}

			metadata.SetID(resourceId)

			if isApprovalPendingScheduleRequestStatus(pointer.From(request.Status)) {
				metadata.SetOperationValue(eligibilityScheduleHandoffKey{}, &eligibilityScheduleHandoff{
					Request: request,
				})
				return nil
			}

			expirationConfigured := isExpirationConfigured(&model, &metadata)
			id := stable.NewIdentityGovernancePrivilegedAccessGroupEligibilityScheduleID(resourceId.ID())
			var verifiedSchedule *stable.PrivilegedAccessGroupEligibilitySchedule
			if err = consistency.WaitUntil(ctx, schedulePollInitialDelay, schedulePollMaxDelay, func(ctx context.Context) (*bool, error) {
				getResp, err := scheduleClient.GetPrivilegedAccessGroupEligibilitySchedule(ctx, id, privilegedaccessgroupeligibilityschedule.DefaultGetPrivilegedAccessGroupEligibilityScheduleOperationOptions())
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

			metadata.SetOperationValue(eligibilityScheduleHandoffKey{}, &eligibilityScheduleHandoff{
				Schedule: verifiedSchedule,
				Request:  request,
			})

			return nil
		},
	}
}

func (r PrivilegedAccessGroupEligibilityScheduleResource) Read() sdk.ResourceFunc {
	return sdk.ResourceFunc{
		Timeout: 5 * time.Minute,
		Func: func(ctx context.Context, metadata sdk.ResourceMetaData) error {
			scheduleClient := metadata.Client.IdentityGovernance.PrivilegedAccessGroupEligibilityScheduleClient
			requestsClient := metadata.Client.IdentityGovernance.PrivilegedAccessGroupEligibilityScheduleRequestClient
			cache := metadata.Client.IdentityGovernance.EligibilityScheduleCache

			resourceId, err := parse.ParsePrivilegedAccessGroupScheduleID(metadata.ResourceData.Id())
			if err != nil {
				return err
			}

			var model PrivilegedAccessGroupScheduleModel
			if err = metadata.Decode(&model); err != nil {
				return fmt.Errorf("decoding: %+v", err)
			}

			var schedule *stable.PrivilegedAccessGroupEligibilitySchedule
			var request *stable.PrivilegedAccessGroupEligibilityScheduleRequest
			fromHandoff := false

			if handedOff, ok := metadata.ConsumeOperationValue(eligibilityScheduleHandoffKey{}); ok {
				if h, ok := handedOff.(*eligibilityScheduleHandoff); ok && h != nil {
					schedule = h.Schedule
					request = h.Request
					fromHandoff = true
				}
			}

			isImport := model.PrincipalId == ""
			id := stable.NewIdentityGovernancePrivilegedAccessGroupEligibilityScheduleID(resourceId.ID())

			if !fromHandoff {
				if !isImport && cache != nil {
					cached, found, err := cache.Get(ctx, model.PrincipalId, resourceId.ID(), func(ctx context.Context) (map[string]stable.PrivilegedAccessGroupEligibilitySchedule, error) {
						return listEligibilitySchedulesByPrincipal(ctx, scheduleClient, model.PrincipalId)
					})
					if err != nil {
						return fmt.Errorf("listing eligibility schedules for principal %q: %+v", model.PrincipalId, err)
					}
					if found {
						c := cached
						schedule = &c
					}
				}

				// Confirm directly on import or unexpected absence from the cached principal listing.
				if schedule == nil {
					scheduleResp, err := scheduleClient.GetPrivilegedAccessGroupEligibilitySchedule(ctx, id, privilegedaccessgroupeligibilityschedule.DefaultGetPrivilegedAccessGroupEligibilityScheduleOperationOptions())
					if err != nil && !response.WasNotFound(scheduleResp.HttpResponse) {
						return fmt.Errorf("retrieving %s: %+v", id, err)
					}
					schedule = scheduleResp.Model
				}

				if schedule == nil || isImport || model.Duration != "" {
					requests, err := listEligibilityRequestsForSchedule(ctx, requestsClient, resourceId.GroupId, resourceId.ID())
					if err != nil {
						return fmt.Errorf("listing requests: %v", err)
					}
					request = pickLatestEligibilityRequest(requests)
				}
			}

			if schedule == nil {
				if request == nil || isRemovalScheduleRequestAction(request.Action) || !isPendingScheduleRequestStatus(pointer.From(request.Status)) {
					return metadata.MarkAsGone(resourceId)
				}
			}

			encodeEligibilityScheduleModel(&model, schedule, request)
			return metadata.Encode(&model)
		},
	}
}

func (r PrivilegedAccessGroupEligibilityScheduleResource) Update() sdk.ResourceFunc {
	return sdk.ResourceFunc{
		Timeout: 5 * time.Minute,
		Func: func(ctx context.Context, metadata sdk.ResourceMetaData) error {
			client := metadata.Client.IdentityGovernance.PrivilegedAccessGroupEligibilityScheduleRequestClient
			scheduleClient := metadata.Client.IdentityGovernance.PrivilegedAccessGroupEligibilityScheduleClient
			cache := metadata.Client.IdentityGovernance.EligibilityScheduleCache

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

			properties := stable.PrivilegedAccessGroupEligibilityScheduleRequest{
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

			resp, err := client.CreatePrivilegedAccessGroupEligibilityScheduleRequest(ctx, properties, privilegedaccessgroupeligibilityschedulerequest.DefaultCreatePrivilegedAccessGroupEligibilityScheduleRequestOperationOptions())
			if err != nil {
				return fmt.Errorf("creating updated eligibility schedule request: %v", err)
			}

			request := resp.Model
			if request == nil {
				return fmt.Errorf("creating updated eligibility schedule request: model was nil")
			}
			if request.Id == nil || *request.Id == "" {
				return fmt.Errorf("creating updated eligibility schedule request: ID returned for request is nil/empty")
			}

			if isTerminalFailureScheduleRequestStatus(pointer.From(request.Status)) {
				return fmt.Errorf("creating updated eligibility schedule request: request is in a terminal failure state (%s)", pointer.From(request.Status))
			}

			newResourceId, err := parse.ParsePrivilegedAccessGroupScheduleID(request.TargetScheduleId.GetOrZero())
			if err != nil {
				return err
			}

			metadata.SetID(newResourceId)

			expirationConfigured := isExpirationConfigured(&model, &metadata)
			id := stable.NewIdentityGovernancePrivilegedAccessGroupEligibilityScheduleID(newResourceId.ID())
			var verifiedSchedule *stable.PrivilegedAccessGroupEligibilitySchedule
			if err = consistency.WaitUntil(ctx, schedulePollInitialDelay, schedulePollMaxDelay, func(ctx context.Context) (*bool, error) {
				getResp, err := scheduleClient.GetPrivilegedAccessGroupEligibilitySchedule(ctx, id, privilegedaccessgroupeligibilityschedule.DefaultGetPrivilegedAccessGroupEligibilityScheduleOperationOptions())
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

			metadata.SetOperationValue(eligibilityScheduleHandoffKey{}, &eligibilityScheduleHandoff{
				Schedule: verifiedSchedule,
				Request:  request,
			})

			return nil
		},
	}
}

func (r PrivilegedAccessGroupEligibilityScheduleResource) Delete() sdk.ResourceFunc {
	return sdk.ResourceFunc{
		Timeout: 5 * time.Minute,
		Func: func(ctx context.Context, metadata sdk.ResourceMetaData) error {
			client := metadata.Client.IdentityGovernance.PrivilegedAccessGroupEligibilityScheduleRequestClient
			cache := metadata.Client.IdentityGovernance.EligibilityScheduleCache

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
				requests, listErr := listEligibilityRequestsForSchedule(ctx, client, resourceId.GroupId, resourceId.ID())
				if listErr != nil {
					return fmt.Errorf("listing requests for cancellation of %s: %v", resourceId.ID(), listErr)
				}
				latest := pickLatestEligibilityRequest(requests)
				if latest == nil || latest.Id == nil || *latest.Id == "" {
					return metadata.MarkAsGone(resourceId)
				}
				return cancelEligibilityRequest(ctx, metadata, client, stable.NewIdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequestID(*latest.Id))
			case PrivilegedAccessGroupScheduleRequestStatusProvisioned,
				PrivilegedAccessGroupScheduleRequestStatusScheduleCreated:
				return revokeEligibilityRequest(ctx, metadata, client, *resourceId, model)
			case PrivilegedAccessGroupScheduleRequestStatusCanceled,
				PrivilegedAccessGroupScheduleRequestStatusRevoked:
				return metadata.MarkAsGone(resourceId)
			}

			return fmt.Errorf("unknown status: %s", model.Status)
		},
	}
}

func listEligibilitySchedulesByPrincipal(ctx context.Context, client *privilegedaccessgroupeligibilityschedule.PrivilegedAccessGroupEligibilityScheduleClient, principalId string) (map[string]stable.PrivilegedAccessGroupEligibilitySchedule, error) {
	options := privilegedaccessgroupeligibilityschedule.ListPrivilegedAccessGroupEligibilitySchedulesOperationOptions{
		Filter: pointer.To(fmt.Sprintf("principalId eq '%s'", odata.EscapeSingleQuote(principalId))),
	}
	resp, err := client.ListPrivilegedAccessGroupEligibilitySchedules(ctx, options)
	if err != nil {
		return nil, err
	}
	out := make(map[string]stable.PrivilegedAccessGroupEligibilitySchedule)
	if resp.Model != nil {
		for _, item := range *resp.Model {
			if item.Id != nil && *item.Id != "" {
				out[*item.Id] = item
			}
		}
	}
	return out, nil
}

func listEligibilityRequestsForSchedule(ctx context.Context, client *privilegedaccessgroupeligibilityschedulerequest.PrivilegedAccessGroupEligibilityScheduleRequestClient, groupId, targetScheduleId string) ([]stable.PrivilegedAccessGroupEligibilityScheduleRequest, error) {
	options := privilegedaccessgroupeligibilityschedulerequest.ListPrivilegedAccessGroupEligibilityScheduleRequestsOperationOptions{
		Filter: pointer.To(fmt.Sprintf("groupId eq '%s' and targetScheduleId eq '%s'", odata.EscapeSingleQuote(groupId), odata.EscapeSingleQuote(targetScheduleId))),
		OrderBy: pointer.To(odata.OrderBy{
			Field:     "createdDateTime",
			Direction: odata.Descending,
		}),
	}
	resp, err := client.ListPrivilegedAccessGroupEligibilityScheduleRequests(ctx, options)
	if err != nil {
		return nil, err
	}
	if resp.Model == nil {
		return nil, nil
	}
	return *resp.Model, nil
}

func encodeEligibilityScheduleModel(model *PrivilegedAccessGroupScheduleModel, schedule *stable.PrivilegedAccessGroupEligibilitySchedule, request *stable.PrivilegedAccessGroupEligibilityScheduleRequest) {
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

	if model.Duration == "" && request != nil && request.ScheduleInfo != nil && request.ScheduleInfo.Expiration != nil {
		if d := request.ScheduleInfo.Expiration.Duration.GetOrZero(); d != "" {
			model.Duration = d
		}
	}
}

func cancelEligibilityRequest(ctx context.Context, metadata sdk.ResourceMetaData, client *privilegedaccessgroupeligibilityschedulerequest.PrivilegedAccessGroupEligibilityScheduleRequestClient, id stable.IdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequestId) error {
	if resp, err := client.CancelPrivilegedAccessGroupEligibilityScheduleRequest(ctx, id, privilegedaccessgroupeligibilityschedulerequest.DefaultCancelPrivilegedAccessGroupEligibilityScheduleRequestOperationOptions()); err != nil {
		if response.WasNotFound(resp.HttpResponse) {
			return metadata.MarkAsGone(id)
		}

		return fmt.Errorf("canceling %s: %v", id, err)
	}

	return nil
}

func revokeEligibilityRequest(ctx context.Context, metadata sdk.ResourceMetaData, client *privilegedaccessgroupeligibilityschedulerequest.PrivilegedAccessGroupEligibilityScheduleRequestClient, id parse.PrivilegedAccessGroupScheduleId, model PrivilegedAccessGroupScheduleModel) error {
	request := stable.PrivilegedAccessGroupEligibilityScheduleRequest{
		AccessId:    stable.PrivilegedAccessGroupRelationships(id.Relationship),
		PrincipalId: nullable.Value(model.PrincipalId),
		GroupId:     nullable.Value(id.GroupId),
		Action:      pointer.To(stable.ScheduleRequestActions_AdminRemove),
	}

	if resp, err := client.CreatePrivilegedAccessGroupEligibilityScheduleRequest(ctx, request, privilegedaccessgroupeligibilityschedulerequest.DefaultCreatePrivilegedAccessGroupEligibilityScheduleRequestOperationOptions()); err != nil {
		if response.WasNotFound(resp.HttpResponse) {
			return metadata.MarkAsGone(&id)
		}

		return fmt.Errorf("creating schedule removal request: %v", err)
	}

	return nil
}
