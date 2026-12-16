// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package identitygovernance

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/go-azure-helpers/lang/pointer"
	"github.com/hashicorp/go-azure-helpers/lang/response"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/stable"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/identitygovernance/stable/privilegedaccessgroupeligibilityschedule"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/identitygovernance/stable/privilegedaccessgroupeligibilityschedulerequest"
	"github.com/hashicorp/go-azure-sdk/sdk/nullable"
	"github.com/hashicorp/go-azure-sdk/sdk/odata"
	"github.com/hashicorp/terraform-provider-azuread/internal/clients"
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
			invalidateEligibilityRelatedCaches(metadata.Client, model.GroupId)
			defer invalidateEligibilityRelatedCaches(metadata.Client, model.GroupId)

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

			resourceId, request, err := resolveEligibilityTargetScheduleID(ctx, client, request)
			if err != nil {
				return fmt.Errorf("resolving targetScheduleId for request %q (status %q): %w", *request.Id, pointer.From(request.Status), err)
			}

			metadata.SetID(resourceId)

			if isApprovalPendingScheduleRequestStatus(pointer.From(request.Status)) {
				metadata.SetOperationValue(eligibilityScheduleHandoffKey{}, &eligibilityScheduleHandoff{
					Request: request,
				})
				return nil
			}

			expirationConfigured := isExpirationConfigured(&model, &metadata)
			startDateCheck := model.StartDate != ""
			verifiedSchedule, finalReq, err := waitForEligibilityScheduleMatch(ctx, scheduleClient, client, resourceId, request, model, expirationConfigured, startDateCheck)
			if err != nil {
				return err
			}

			metadata.SetOperationValue(eligibilityScheduleHandoffKey{}, &eligibilityScheduleHandoff{
				Schedule: verifiedSchedule,
				Request:  finalReq,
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
				cachedMissConfirmed := false
				if !isImport && cache != nil {
					cached, found, cacheErr := cache.Get(ctx, model.PrincipalId, resourceId.ID(), func(ctx context.Context) (map[string]stable.PrivilegedAccessGroupEligibilitySchedule, error) {
						return listEligibilitySchedulesByPrincipal(ctx, scheduleClient, model.PrincipalId)
					})
					if cacheErr == nil {
						if found {
							c := cached
							if !isScheduleExpired(&c.ScheduleInfo, time.Now().UTC()) && !isInactiveScheduleStatus(c.Status.GetOrZero()) {
								schedule = &c
							}
						} else {
							cachedMissConfirmed = true
						}
					}
				}

				// Confirm directly on import, listing error, expired/inactive cache entry, or unexpected absence.
				if schedule == nil {
					scheduleResp, err := scheduleClient.GetPrivilegedAccessGroupEligibilitySchedule(ctx, id, privilegedaccessgroupeligibilityschedule.DefaultGetPrivilegedAccessGroupEligibilityScheduleOperationOptions())
					if err != nil && !response.WasNotFound(scheduleResp.HttpResponse) {
						return fmt.Errorf("retrieving %s: %+v", id, err)
					}
					if err == nil && scheduleResp.Model != nil {
						if isInactiveScheduleStatus(scheduleResp.Model.Status.GetOrZero()) {
							return metadata.MarkAsGone(resourceId)
						}
						if !isScheduleModelComplete(pointer.From(scheduleResp.Model.Id), scheduleResp.Model.GroupId.GetOrZero(), scheduleResp.Model.PrincipalId.GetOrZero(), string(scheduleResp.Model.AccessId), &scheduleResp.Model.ScheduleInfo) {
							return fmt.Errorf("retrieving %s: Graph returned incomplete schedule model", id)
						}
						schedule = scheduleResp.Model
					} else if !cachedMissConfirmed && !isImport {
						timer := time.NewTimer(schedulePollInitialDelay)
						select {
						case <-ctx.Done():
							timer.Stop()
							return ctx.Err()
						case <-timer.C:
						}
						retryResp, retryErr := scheduleClient.GetPrivilegedAccessGroupEligibilitySchedule(ctx, id, privilegedaccessgroupeligibilityschedule.DefaultGetPrivilegedAccessGroupEligibilityScheduleOperationOptions())
						if retryErr != nil && !response.WasNotFound(retryResp.HttpResponse) {
							return fmt.Errorf("re-checking %s: %+v", id, retryErr)
						}
						if retryErr == nil && retryResp.Model != nil {
							if isInactiveScheduleStatus(retryResp.Model.Status.GetOrZero()) {
								return metadata.MarkAsGone(resourceId)
							}
							if !isScheduleModelComplete(pointer.From(retryResp.Model.Id), retryResp.Model.GroupId.GetOrZero(), retryResp.Model.PrincipalId.GetOrZero(), string(retryResp.Model.AccessId), &retryResp.Model.ScheduleInfo) {
								return fmt.Errorf("re-checking %s: Graph returned incomplete schedule model", id)
							}
							schedule = retryResp.Model
						}
					}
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
				if request == nil || !shouldRetainRequestWithoutSchedule(pointer.From(request.Status), request.Action, request.CreatedDateTime.GetOrZero(), request.ScheduleInfo, time.Now().UTC()) {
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

			// Preserve prior state if Update fails before verification completes so
			// rejected justification/ticket/schedule changes are not persisted to state.
			metadata.ResourceData.Partial(true)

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
			invalidateEligibilityRelatedCaches(metadata.Client, model.GroupId)
			defer invalidateEligibilityRelatedCaches(metadata.Client, model.GroupId)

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

			newResourceId, request, err := resolveEligibilityTargetScheduleID(ctx, client, request)
			if err != nil {
				return fmt.Errorf("resolving targetScheduleId for update request %q (status %q): %w", *request.Id, pointer.From(request.Status), err)
			}

			metadata.SetID(newResourceId)

			if isApprovalPendingScheduleRequestStatus(pointer.From(request.Status)) {
				metadata.ResourceData.Partial(false)
				metadata.SetOperationValue(eligibilityScheduleHandoffKey{}, &eligibilityScheduleHandoff{
					Request: request,
				})
				return nil
			}

			expirationConfigured := isExpirationConfigured(&model, &metadata)
			startDateCheck := metadata.ResourceData.HasChange("start_date")
			verifiedSchedule, finalReq, err := waitForEligibilityScheduleMatch(ctx, scheduleClient, client, newResourceId, request, model, expirationConfigured, startDateCheck)
			if err != nil {
				if isTerminalScheduleRequestError(err) {
					metadata.SetID(resourceId)
				}
				return err
			}

			metadata.ResourceData.Partial(false)
			metadata.SetOperationValue(eligibilityScheduleHandoffKey{}, &eligibilityScheduleHandoff{
				Schedule: verifiedSchedule,
				Request:  finalReq,
			})

			return nil
		},
	}
}

func (r PrivilegedAccessGroupEligibilityScheduleResource) Delete() sdk.ResourceFunc {
	return sdk.ResourceFunc{
		Timeout: 5 * time.Minute,
		Func: func(ctx context.Context, metadata sdk.ResourceMetaData) error {
			requestClient := metadata.Client.IdentityGovernance.PrivilegedAccessGroupEligibilityScheduleRequestClient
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
			invalidateEligibilityRelatedCaches(metadata.Client, model.GroupId)
			defer invalidateEligibilityRelatedCaches(metadata.Client, model.GroupId)

			scheduleID := stable.NewIdentityGovernancePrivilegedAccessGroupEligibilityScheduleID(resourceId.ID())
			schedResp, err := scheduleClient.GetPrivilegedAccessGroupEligibilitySchedule(ctx, scheduleID, privilegedaccessgroupeligibilityschedule.DefaultGetPrivilegedAccessGroupEligibilityScheduleOperationOptions())
			if err != nil && !response.WasNotFound(schedResp.HttpResponse) {
				return fmt.Errorf("checking %s before deletion: %v", scheduleID, err)
			}

			if schedResp.Model != nil && !response.WasNotFound(schedResp.HttpResponse) {
				if isInactiveScheduleStatus(schedResp.Model.Status.GetOrZero()) {
					return metadata.MarkAsGone(resourceId)
				}
				return revokeAndVerifyEligibilitySchedule(ctx, scheduleClient, requestClient, *resourceId, model, false)
			}

			requests, listErr := listEligibilityRequestsForSchedule(ctx, requestClient, resourceId.GroupId, resourceId.ID())
			if listErr != nil {
				return fmt.Errorf("listing requests for cancellation of %s: %v", resourceId.ID(), listErr)
			}
			latest := pickLatestEligibilityRequest(requests)
			if latest == nil || latest.Id == nil || *latest.Id == "" {
				return confirmEligibilityScheduleAbsentOrRevoke(ctx, metadata, scheduleClient, requestClient, *resourceId, model)
			}
			latestStatus := pointer.From(latest.Status)
			if isRemovalScheduleRequestAction(latest.Action) {
				if isPendingScheduleRequestStatus(latestStatus) {
					reqID := stable.NewIdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequestID(*latest.Id)
					if waitErr := consistency.WaitUntil(ctx, schedulePollInitialDelay, schedulePollMaxDelay, func(ctx context.Context) (*bool, error) {
						reqResp, reqErr := requestClient.GetPrivilegedAccessGroupEligibilityScheduleRequest(ctx, reqID, privilegedaccessgroupeligibilityschedulerequest.DefaultGetPrivilegedAccessGroupEligibilityScheduleRequestOperationOptions())
						if reqErr != nil {
							if response.WasNotFound(reqResp.HttpResponse) {
								return pointer.To(true), nil
							}
							return nil, fmt.Errorf("checking pending removal request %s: %v", reqID, reqErr)
						}
						if reqResp.Model == nil {
							return pointer.To(false), nil
						}
						st := pointer.From(reqResp.Model.Status)
						if isPendingScheduleRequestStatus(st) {
							return pointer.To(false), nil
						}
						return pointer.To(true), nil
					}); waitErr != nil {
						return fmt.Errorf("waiting for pending removal request %s: %v", reqID, waitErr)
					}
				}
				return confirmEligibilityScheduleAbsentOrRevoke(ctx, metadata, scheduleClient, requestClient, *resourceId, model)
			}
			if latestStatus == PrivilegedAccessGroupScheduleRequestStatusGranted {
				var shouldRevoke bool
				reqID := stable.NewIdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequestID(*latest.Id)
				if waitErr := consistency.WaitUntil(ctx, schedulePollInitialDelay, schedulePollMaxDelay, func(ctx context.Context) (*bool, error) {
					getResp, getErr := scheduleClient.GetPrivilegedAccessGroupEligibilitySchedule(ctx, scheduleID, privilegedaccessgroupeligibilityschedule.DefaultGetPrivilegedAccessGroupEligibilityScheduleOperationOptions())
					if getErr == nil && getResp.Model != nil {
						if isInactiveScheduleStatus(getResp.Model.Status.GetOrZero()) {
							return pointer.To(true), nil
						}
						shouldRevoke = true
						return pointer.To(true), nil
					}
					reqResp, reqErr := requestClient.GetPrivilegedAccessGroupEligibilityScheduleRequest(ctx, reqID, privilegedaccessgroupeligibilityschedulerequest.DefaultGetPrivilegedAccessGroupEligibilityScheduleRequestOperationOptions())
					if reqErr != nil {
						if response.WasNotFound(reqResp.HttpResponse) {
							return pointer.To(true), nil
						}
						return nil, fmt.Errorf("checking granted request %s before deletion: %v", reqID, reqErr)
					}
					if reqResp.Model == nil {
						return pointer.To(false), nil
					}
					st := pointer.From(reqResp.Model.Status)
					if isTerminalFailureScheduleRequestStatus(st) {
						return pointer.To(true), nil
					}
					if st == PrivilegedAccessGroupScheduleRequestStatusProvisioned || st == PrivilegedAccessGroupScheduleRequestStatusScheduleCreated {
						shouldRevoke = true
						return pointer.To(true), nil
					}
					if isScheduleExpired(reqResp.Model.ScheduleInfo, time.Now().UTC()) {
						return pointer.To(true), nil
					}
					return pointer.To(false), nil
				}); waitErr != nil {
					return fmt.Errorf("waiting for granted request %s before deletion: %v", reqID, waitErr)
				}
				if shouldRevoke {
					return revokeAndVerifyEligibilitySchedule(ctx, scheduleClient, requestClient, *resourceId, model, false)
				}
				return metadata.MarkAsGone(resourceId)
			}
			if latestStatus == PrivilegedAccessGroupScheduleRequestStatusProvisioned || latestStatus == PrivilegedAccessGroupScheduleRequestStatusScheduleCreated {
				return revokeAndVerifyEligibilitySchedule(ctx, scheduleClient, requestClient, *resourceId, model, true)
			}
			if !isPendingScheduleRequestStatus(latestStatus) {
				return confirmEligibilityScheduleAbsentOrRevoke(ctx, metadata, scheduleClient, requestClient, *resourceId, model)
			}

			reqID := stable.NewIdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequestID(*latest.Id)
			cancelResp, cancelErr := requestClient.CancelPrivilegedAccessGroupEligibilityScheduleRequest(ctx, reqID, privilegedaccessgroupeligibilityschedulerequest.DefaultCancelPrivilegedAccessGroupEligibilityScheduleRequestOperationOptions())
			if cancelErr != nil {
				if response.WasNotFound(cancelResp.HttpResponse) {
					recheckResp, recheckErr := scheduleClient.GetPrivilegedAccessGroupEligibilitySchedule(ctx, scheduleID, privilegedaccessgroupeligibilityschedule.DefaultGetPrivilegedAccessGroupEligibilityScheduleOperationOptions())
					if recheckErr != nil && !response.WasNotFound(recheckResp.HttpResponse) {
						return fmt.Errorf("re-checking %s after cancel 404: %v", scheduleID, recheckErr)
					}
					if recheckResp.Model != nil && !response.WasNotFound(recheckResp.HttpResponse) {
						if isInactiveScheduleStatus(recheckResp.Model.Status.GetOrZero()) {
							return metadata.MarkAsGone(resourceId)
						}
						return revokeAndVerifyEligibilitySchedule(ctx, scheduleClient, requestClient, *resourceId, model, false)
					}
					return metadata.MarkAsGone(resourceId)
				}
				return fmt.Errorf("canceling %s: %v", reqID, cancelErr)
			}

			postCancelResp, postCancelErr := scheduleClient.GetPrivilegedAccessGroupEligibilitySchedule(ctx, scheduleID, privilegedaccessgroupeligibilityschedule.DefaultGetPrivilegedAccessGroupEligibilityScheduleOperationOptions())
			if postCancelErr == nil && postCancelResp.Model != nil && !isInactiveScheduleStatus(postCancelResp.Model.Status.GetOrZero()) {
				return revokeAndVerifyEligibilitySchedule(ctx, scheduleClient, requestClient, *resourceId, model, false)
			}

			return nil
		},
	}
}

func waitForEligibilityScheduleMatch(
	ctx context.Context,
	scheduleClient *privilegedaccessgroupeligibilityschedule.PrivilegedAccessGroupEligibilityScheduleClient,
	requestClient *privilegedaccessgroupeligibilityschedulerequest.PrivilegedAccessGroupEligibilityScheduleRequestClient,
	resourceId *parse.PrivilegedAccessGroupScheduleId,
	request *stable.PrivilegedAccessGroupEligibilityScheduleRequest,
	model PrivilegedAccessGroupScheduleModel,
	expirationConfigured bool,
	startDateCheck bool,
) (*stable.PrivilegedAccessGroupEligibilitySchedule, *stable.PrivilegedAccessGroupEligibilityScheduleRequest, error) {
	id := stable.NewIdentityGovernancePrivilegedAccessGroupEligibilityScheduleID(resourceId.ID())
	var verifiedSchedule *stable.PrivilegedAccessGroupEligibilitySchedule
	finalReq := request
	attempt := 0
	requestConfirmed := request == nil || request.Id == nil || *request.Id == "" || isConfirmedScheduleRequestStatus(pointer.From(request.Status))

	err := consistency.WaitUntil(ctx, schedulePollInitialDelay, schedulePollMaxDelay, func(ctx context.Context) (*bool, error) {
		attempt++

		if !requestConfirmed {
			reqID := stable.NewIdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequestID(*request.Id)
			reqResp, reqErr := requestClient.GetPrivilegedAccessGroupEligibilityScheduleRequest(ctx, reqID, privilegedaccessgroupeligibilityschedulerequest.DefaultGetPrivilegedAccessGroupEligibilityScheduleRequestOperationOptions())
			if reqErr != nil && !response.WasNotFound(reqResp.HttpResponse) {
				return nil, fmt.Errorf("checking eligibility schedule request %s: %+v", *request.Id, reqErr)
			}
			if reqErr == nil && reqResp.Model != nil {
				finalReq = reqResp.Model
				status := pointer.From(reqResp.Model.Status)
				if isTerminalFailureScheduleRequestStatus(status) {
					return nil, terminalScheduleRequestError{requestID: *request.Id, status: status}
				}
				if isApprovalPendingScheduleRequestStatus(status) {
					return pointer.To(true), nil
				}
				if isConfirmedScheduleRequestStatus(status) {
					requestConfirmed = true
				}
			}
			if !requestConfirmed {
				return pointer.To(false), nil
			}
		}

		getResp, err := scheduleClient.GetPrivilegedAccessGroupEligibilitySchedule(ctx, id, privilegedaccessgroupeligibilityschedule.DefaultGetPrivilegedAccessGroupEligibilityScheduleOperationOptions())
		if err != nil && !response.WasNotFound(getResp.HttpResponse) {
			return nil, fmt.Errorf("waiting for %s: %+v", id, err)
		}
		if err == nil && getResp.Model != nil {
			if scheduleMatchesModel(
				&getResp.Model.ScheduleInfo,
				getResp.Model.GroupId.GetOrZero(),
				getResp.Model.PrincipalId.GetOrZero(),
				string(getResp.Model.AccessId),
				getResp.Model.Status.GetOrZero(),
				model,
				expirationConfigured,
				startDateCheck,
			) {
				verifiedSchedule = getResp.Model
				return pointer.To(true), nil
			}
		}

		if attempt >= 2 && request != nil && request.Id != nil && *request.Id != "" {
			reqID := stable.NewIdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequestID(*request.Id)
			reqResp, reqErr := requestClient.GetPrivilegedAccessGroupEligibilityScheduleRequest(ctx, reqID, privilegedaccessgroupeligibilityschedulerequest.DefaultGetPrivilegedAccessGroupEligibilityScheduleRequestOperationOptions())
			if reqErr == nil && reqResp.Model != nil {
				finalReq = reqResp.Model
				status := pointer.From(reqResp.Model.Status)
				if isTerminalFailureScheduleRequestStatus(status) {
					return nil, terminalScheduleRequestError{requestID: *request.Id, status: status}
				}
				if isApprovalPendingScheduleRequestStatus(status) {
					return pointer.To(true), nil
				}
			}
		}

		return pointer.To(false), nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("retrieving %s: %w", id, err)
	}
	return verifiedSchedule, finalReq, nil
}

func revokeAndVerifyEligibilitySchedule(
	ctx context.Context,
	scheduleClient *privilegedaccessgroupeligibilityschedule.PrivilegedAccessGroupEligibilityScheduleClient,
	requestClient *privilegedaccessgroupeligibilityschedulerequest.PrivilegedAccessGroupEligibilityScheduleRequestClient,
	id parse.PrivilegedAccessGroupScheduleId,
	model PrivilegedAccessGroupScheduleModel,
	allowBadRequestVerify bool,
) error {
	request := stable.PrivilegedAccessGroupEligibilityScheduleRequest{
		AccessId:    stable.PrivilegedAccessGroupRelationships(id.Relationship),
		PrincipalId: nullable.Value(model.PrincipalId),
		GroupId:     nullable.Value(id.GroupId),
		Action:      pointer.To(stable.ScheduleRequestActions_AdminRemove),
	}

	scheduleID := stable.NewIdentityGovernancePrivilegedAccessGroupEligibilityScheduleID(id.ID())

	resp, err := requestClient.CreatePrivilegedAccessGroupEligibilityScheduleRequest(ctx, request, privilegedaccessgroupeligibilityschedulerequest.DefaultCreatePrivilegedAccessGroupEligibilityScheduleRequestOperationOptions())
	if err != nil {
		if response.WasNotFound(resp.HttpResponse) || (allowBadRequestVerify && response.WasBadRequest(resp.HttpResponse) && isRemovalNotFoundError(resp.OData, err)) {
			statusCode := resp.HttpResponse.StatusCode
			if err := consistency.WaitUntilConsecutive(ctx, schedulePollInitialDelay, schedulePollMaxDelay, 2, func(ctx context.Context) (*bool, error) {
				verifyResp, verifyErr := scheduleClient.GetPrivilegedAccessGroupEligibilitySchedule(ctx, scheduleID, privilegedaccessgroupeligibilityschedule.DefaultGetPrivilegedAccessGroupEligibilityScheduleOperationOptions())
				if verifyErr != nil && !response.WasNotFound(verifyResp.HttpResponse) {
					return nil, fmt.Errorf("verifying removal after %d for %s: %+v", statusCode, scheduleID, verifyErr)
				}
				if verifyErr == nil && verifyResp.Model != nil && !isInactiveScheduleStatus(verifyResp.Model.Status.GetOrZero()) {
					return nil, fmt.Errorf("removal request returned %d while eligibility schedule %s remained active", statusCode, scheduleID)
				}
				if model.PrincipalId != "" {
					listed, listErr := listEligibilitySchedulesByPrincipal(ctx, scheduleClient, model.PrincipalId)
					if listErr == nil {
						for _, s := range listed {
							if strings.EqualFold(s.GroupId.GetOrZero(), id.GroupId) &&
								string(s.AccessId) == id.Relationship &&
								!isInactiveScheduleStatus(s.Status.GetOrZero()) {
								return nil, fmt.Errorf("removal request returned %d while eligibility schedule %s remained active in principal listing", statusCode, pointer.From(s.Id))
							}
						}
					}
				}
				return pointer.To(true), nil
			}); err != nil {
				return err
			}
			return nil
		}
		return fmt.Errorf("creating schedule removal request: %v", err)
	}

	var removeReqID string
	if resp.Model != nil {
		status := pointer.From(resp.Model.Status)
		if isTerminalFailureRemovalRequestStatus(status) {
			return fmt.Errorf("schedule removal request failed with status %q", status)
		}
		if resp.Model.Id != nil {
			removeReqID = *resp.Model.Id
		}
	}

	attempt := 0
	if err := consistency.WaitUntilConsecutive(ctx, schedulePollInitialDelay, schedulePollMaxDelay, 2, func(ctx context.Context) (*bool, error) {
		attempt++
		getResp, getErr := scheduleClient.GetPrivilegedAccessGroupEligibilitySchedule(ctx, scheduleID, privilegedaccessgroupeligibilityschedule.DefaultGetPrivilegedAccessGroupEligibilityScheduleOperationOptions())
		if getErr != nil {
			if response.WasNotFound(getResp.HttpResponse) {
				return pointer.To(true), nil
			}
			return nil, fmt.Errorf("verifying removal of %s: %+v", scheduleID, getErr)
		}
		if getResp.Model != nil && isInactiveScheduleStatus(getResp.Model.Status.GetOrZero()) {
			return pointer.To(true), nil
		}
		if attempt >= 2 && removeReqID != "" {
			reqID := stable.NewIdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequestID(removeReqID)
			reqResp, reqErr := requestClient.GetPrivilegedAccessGroupEligibilityScheduleRequest(ctx, reqID, privilegedaccessgroupeligibilityschedulerequest.DefaultGetPrivilegedAccessGroupEligibilityScheduleRequestOperationOptions())
			if reqErr == nil && reqResp.Model != nil {
				status := pointer.From(reqResp.Model.Status)
				if isTerminalFailureRemovalRequestStatus(status) {
					return nil, fmt.Errorf("schedule removal request %s transitioned to %q while schedule remained active", removeReqID, status)
				}
			}
		}
		return pointer.To(false), nil
	}); err != nil {
		return fmt.Errorf("verifying schedule removal for %s: %v", id.ID(), err)
	}

	return nil
}

func invalidateEligibilityRelatedCaches(c *clients.Client, groupID string) {
	if c == nil || groupID == "" {
		return
	}
	if c.Policies != nil {
		c.Policies.GroupPolicyCache.Invalidate(groupID)
	}
}

func resolveEligibilityTargetScheduleID(
	ctx context.Context,
	requestClient *privilegedaccessgroupeligibilityschedulerequest.PrivilegedAccessGroupEligibilityScheduleRequestClient,
	request *stable.PrivilegedAccessGroupEligibilityScheduleRequest,
) (*parse.PrivilegedAccessGroupScheduleId, *stable.PrivilegedAccessGroupEligibilityScheduleRequest, error) {
	if raw := request.TargetScheduleId.GetOrZero(); raw != "" {
		id, err := parse.ParsePrivilegedAccessGroupScheduleID(raw)
		return id, request, err
	}
	if request.Id == nil || *request.Id == "" {
		return nil, request, fmt.Errorf("request ID is empty and targetScheduleId is missing")
	}

	reqID := stable.NewIdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequestID(*request.Id)
	latestReq := request
	var resolved *parse.PrivilegedAccessGroupScheduleId
	err := consistency.WaitUntil(ctx, schedulePollInitialDelay, schedulePollMaxDelay, func(ctx context.Context) (*bool, error) {
		resp, getErr := requestClient.GetPrivilegedAccessGroupEligibilityScheduleRequest(ctx, reqID, privilegedaccessgroupeligibilityschedulerequest.DefaultGetPrivilegedAccessGroupEligibilityScheduleRequestOperationOptions())
		if getErr != nil {
			if response.WasNotFound(resp.HttpResponse) {
				return pointer.To(false), nil
			}
			return nil, fmt.Errorf("polling eligibility schedule request %s for targetScheduleId: %v", *request.Id, getErr)
		}
		if resp.Model == nil {
			return pointer.To(false), nil
		}
		latestReq = resp.Model
		status := pointer.From(resp.Model.Status)
		if isTerminalFailureScheduleRequestStatus(status) {
			return nil, terminalScheduleRequestError{requestID: *request.Id, status: status}
		}
		if raw := resp.Model.TargetScheduleId.GetOrZero(); raw != "" {
			parsed, parseErr := parse.ParsePrivilegedAccessGroupScheduleID(raw)
			if parseErr != nil {
				return nil, parseErr
			}
			resolved = parsed
			return pointer.To(true), nil
		}
		return pointer.To(false), nil
	})
	if err != nil {
		return nil, latestReq, err
	}
	return resolved, latestReq, nil
}

func confirmEligibilityScheduleAbsentOrRevoke(
	ctx context.Context,
	metadata sdk.ResourceMetaData,
	scheduleClient *privilegedaccessgroupeligibilityschedule.PrivilegedAccessGroupEligibilityScheduleClient,
	requestClient *privilegedaccessgroupeligibilityschedulerequest.PrivilegedAccessGroupEligibilityScheduleRequestClient,
	resourceId parse.PrivilegedAccessGroupScheduleId,
	model PrivilegedAccessGroupScheduleModel,
) error {
	scheduleID := stable.NewIdentityGovernancePrivilegedAccessGroupEligibilityScheduleID(resourceId.ID())
	err := consistency.WaitUntilConsecutive(ctx, schedulePollInitialDelay, schedulePollMaxDelay, 2, func(ctx context.Context) (*bool, error) {
		getResp, getErr := scheduleClient.GetPrivilegedAccessGroupEligibilitySchedule(ctx, scheduleID, privilegedaccessgroupeligibilityschedule.DefaultGetPrivilegedAccessGroupEligibilityScheduleOperationOptions())
		if getErr != nil {
			if !response.WasNotFound(getResp.HttpResponse) {
				return nil, fmt.Errorf("confirming absence of %s: %+v", scheduleID, getErr)
			}
		} else if getResp.Model != nil && !isInactiveScheduleStatus(getResp.Model.Status.GetOrZero()) {
			return nil, errActiveScheduleFound
		}

		if model.PrincipalId != "" {
			live, listErr := listEligibilitySchedulesByPrincipal(ctx, scheduleClient, model.PrincipalId)
			if listErr != nil {
				return nil, fmt.Errorf("confirming absence of %s in principal listing: %+v", scheduleID, listErr)
			}
			for _, item := range live {
				if strings.EqualFold(pointer.From(item.Id), resourceId.ID()) && !isInactiveScheduleStatus(item.Status.GetOrZero()) {
					return nil, errActiveScheduleFound
				}
			}
		}
		return pointer.To(true), nil
	})
	if errors.Is(err, errActiveScheduleFound) {
		return revokeAndVerifyEligibilitySchedule(ctx, scheduleClient, requestClient, resourceId, model, false)
	}
	if err != nil {
		return fmt.Errorf("confirming absence of eligibility schedule %s before deletion: %v", resourceId.ID(), err)
	}
	return metadata.MarkAsGone(&resourceId)
}

func listEligibilitySchedulesByPrincipal(ctx context.Context, client *privilegedaccessgroupeligibilityschedule.PrivilegedAccessGroupEligibilityScheduleClient, principalId string) (map[string]stable.PrivilegedAccessGroupEligibilitySchedule, error) {
	options := privilegedaccessgroupeligibilityschedule.ListPrivilegedAccessGroupEligibilitySchedulesOperationOptions{
		Filter: pointer.To(fmt.Sprintf("principalId eq '%s'", odata.EscapeSingleQuote(principalId))),
		Select: &[]string{"id", "groupId", "principalId", "accessId", "status", "scheduleInfo"},
	}
	resp, err := client.ListPrivilegedAccessGroupEligibilitySchedules(ctx, options)
	if err != nil {
		return nil, err
	}
	out := make(map[string]stable.PrivilegedAccessGroupEligibilitySchedule)
	if resp.Model != nil {
		for _, item := range *resp.Model {
			if isScheduleModelComplete(pointer.From(item.Id), item.GroupId.GetOrZero(), item.PrincipalId.GetOrZero(), string(item.AccessId), &item.ScheduleInfo) {
				out[*item.Id] = item
			}
		}
	}
	return out, nil
}

func listEligibilityRequestsForSchedule(ctx context.Context, client *privilegedaccessgroupeligibilityschedulerequest.PrivilegedAccessGroupEligibilityScheduleRequestClient, groupId, targetScheduleId string) ([]stable.PrivilegedAccessGroupEligibilityScheduleRequest, error) {
	options := privilegedaccessgroupeligibilityschedulerequest.ListPrivilegedAccessGroupEligibilityScheduleRequestsOperationOptions{
		Filter: pointer.To(fmt.Sprintf("groupId eq '%s' and targetScheduleId eq '%s'", odata.EscapeSingleQuote(groupId), odata.EscapeSingleQuote(targetScheduleId))),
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

	if model.Duration == "" && request != nil && !isPendingScheduleRequestStatus(pointer.From(request.Status)) && !isInactiveScheduleStatus(pointer.From(request.Status)) && request.ScheduleInfo != nil && request.ScheduleInfo.Expiration != nil {
		if d := request.ScheduleInfo.Expiration.Duration.GetOrZero(); d != "" {
			if schedule == nil || durationMatchesScheduleSpan(d, model.StartDate, model.ExpirationDate) {
				model.Duration = d
			}
		}
	}
}
