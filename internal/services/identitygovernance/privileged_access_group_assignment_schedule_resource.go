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
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/identitygovernance/stable/privilegedaccessgroupassignmentschedule"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/identitygovernance/stable/privilegedaccessgroupassignmentschedulerequest"
	"github.com/hashicorp/go-azure-sdk/sdk/nullable"
	"github.com/hashicorp/go-azure-sdk/sdk/odata"
	"github.com/hashicorp/terraform-provider-azuread/internal/clients"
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
			invalidateAssignmentRelatedCaches(metadata.Client, model.GroupId)
			defer invalidateAssignmentRelatedCaches(metadata.Client, model.GroupId)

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

			resourceId, request, err := resolveAssignmentTargetScheduleID(ctx, client, request)
			if err != nil {
				return fmt.Errorf("resolving targetScheduleId for request %q (status %q): %w", *request.Id, pointer.From(request.Status), err)
			}

			metadata.SetID(resourceId)

			if isApprovalPendingScheduleRequestStatus(pointer.From(request.Status)) {
				metadata.SetOperationValue(assignmentScheduleHandoffKey{}, &assignmentScheduleHandoff{
					Request: request,
				})
				return nil
			}

			expirationConfigured := isExpirationConfigured(&model, &metadata)
			startDateCheck := model.StartDate != ""
			verifiedSchedule, finalReq, err := waitForAssignmentScheduleMatch(ctx, scheduleClient, client, resourceId, request, model, expirationConfigured, startDateCheck)
			if err != nil {
				return err
			}

			metadata.SetOperationValue(assignmentScheduleHandoffKey{}, &assignmentScheduleHandoff{
				Schedule: verifiedSchedule,
				Request:  finalReq,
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
				cachedMissConfirmed := false
				if !isImport && cache != nil {
					cached, found, cacheErr := cache.Get(ctx, model.PrincipalId, resourceId.ID(), func(ctx context.Context) (map[string]stable.PrivilegedAccessGroupAssignmentSchedule, error) {
						return listAssignmentSchedulesByPrincipal(ctx, scheduleClient, model.PrincipalId)
					})
					if cacheErr == nil {
						if found {
							c := cached
							// Never trust a cached schedule that is expired or inactive; verify live.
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
					scheduleResp, err := scheduleClient.GetPrivilegedAccessGroupAssignmentSchedule(ctx, id, privilegedaccessgroupassignmentschedule.DefaultGetPrivilegedAccessGroupAssignmentScheduleOperationOptions())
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
						// Avoid dropping state on a single transient 404 when no clean principal listing confirmed absence.
						timer := time.NewTimer(schedulePollInitialDelay)
						select {
						case <-ctx.Done():
							timer.Stop()
							return ctx.Err()
						case <-timer.C:
						}
						retryResp, retryErr := scheduleClient.GetPrivilegedAccessGroupAssignmentSchedule(ctx, id, privilegedaccessgroupassignmentschedule.DefaultGetPrivilegedAccessGroupAssignmentScheduleOperationOptions())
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
					requests, err := listAssignmentRequestsForSchedule(ctx, requestsClient, resourceId.GroupId, resourceId.ID())
					if err != nil {
						return fmt.Errorf("listing requests: %v", err)
					}
					request = pickLatestAssignmentRequest(requests)
				}
			}

			if schedule == nil {
				if request == nil || !shouldRetainRequestWithoutSchedule(pointer.From(request.Status), request.Action, request.CreatedDateTime.GetOrZero(), request.ScheduleInfo, time.Now().UTC()) {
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
			invalidateAssignmentRelatedCaches(metadata.Client, model.GroupId)
			defer invalidateAssignmentRelatedCaches(metadata.Client, model.GroupId)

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

			newResourceId, request, err := resolveAssignmentTargetScheduleID(ctx, client, request)
			if err != nil {
				return fmt.Errorf("resolving targetScheduleId for update request %q (status %q): %w", *request.Id, pointer.From(request.Status), err)
			}

			// Persist the accepted target schedule ID immediately while Partial(true)
			// keeps other attributes rolled back if verification later times out.
			metadata.SetID(newResourceId)

			if isApprovalPendingScheduleRequestStatus(pointer.From(request.Status)) {
				metadata.ResourceData.Partial(false)
				metadata.SetOperationValue(assignmentScheduleHandoffKey{}, &assignmentScheduleHandoff{
					Request: request,
				})
				return nil
			}

			expirationConfigured := isExpirationConfigured(&model, &metadata)
			startDateCheck := metadata.ResourceData.HasChange("start_date")
			verifiedSchedule, finalReq, err := waitForAssignmentScheduleMatch(ctx, scheduleClient, client, newResourceId, request, model, expirationConfigured, startDateCheck)
			if err != nil {
				if isTerminalScheduleRequestError(err) {
					// Confirmed terminal failure means the update was rejected; restore the prior active schedule ID.
					metadata.SetID(resourceId)
				}
				return err
			}

			metadata.ResourceData.Partial(false)
			metadata.SetOperationValue(assignmentScheduleHandoffKey{}, &assignmentScheduleHandoff{
				Schedule: verifiedSchedule,
				Request:  finalReq,
			})

			return nil
		},
	}
}

func (r PrivilegedAccessGroupAssignmentScheduleResource) Delete() sdk.ResourceFunc {
	return sdk.ResourceFunc{
		Timeout: 5 * time.Minute,
		Func: func(ctx context.Context, metadata sdk.ResourceMetaData) error {
			requestClient := metadata.Client.IdentityGovernance.PrivilegedAccessGroupAssignmentScheduleRequestClient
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
			invalidateAssignmentRelatedCaches(metadata.Client, model.GroupId)
			defer invalidateAssignmentRelatedCaches(metadata.Client, model.GroupId)

			// Reconcile live remote state rather than trusting potentially stale Terraform status.
			scheduleID := stable.NewIdentityGovernancePrivilegedAccessGroupAssignmentScheduleID(resourceId.ID())
			schedResp, err := scheduleClient.GetPrivilegedAccessGroupAssignmentSchedule(ctx, scheduleID, privilegedaccessgroupassignmentschedule.DefaultGetPrivilegedAccessGroupAssignmentScheduleOperationOptions())
			if err != nil && !response.WasNotFound(schedResp.HttpResponse) {
				return fmt.Errorf("checking %s before deletion: %v", scheduleID, err)
			}

			if schedResp.Model != nil && !response.WasNotFound(schedResp.HttpResponse) {
				if isInactiveScheduleStatus(schedResp.Model.Status.GetOrZero()) {
					return metadata.MarkAsGone(resourceId)
				}
				return revokeAndVerifyAssignmentSchedule(ctx, scheduleClient, requestClient, *resourceId, model, false)
			}

			// Schedule is not active; check for an outstanding pending or just-provisioned request.
			requests, listErr := listAssignmentRequestsForSchedule(ctx, requestClient, resourceId.GroupId, resourceId.ID())
			if listErr != nil {
				return fmt.Errorf("listing requests for cancellation of %s: %v", resourceId.ID(), listErr)
			}
			latest := pickLatestAssignmentRequest(requests)
			if latest == nil || latest.Id == nil || *latest.Id == "" {
				return confirmAssignmentScheduleAbsentOrRevoke(ctx, metadata, scheduleClient, requestClient, *resourceId, model)
			}
			latestStatus := pointer.From(latest.Status)
			if isRemovalScheduleRequestAction(latest.Action) {
				if isPendingScheduleRequestStatus(latestStatus) {
					reqID := stable.NewIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequestID(*latest.Id)
					if waitErr := consistency.WaitUntil(ctx, schedulePollInitialDelay, schedulePollMaxDelay, func(ctx context.Context) (*bool, error) {
						reqResp, reqErr := requestClient.GetPrivilegedAccessGroupAssignmentScheduleRequest(ctx, reqID, privilegedaccessgroupassignmentschedulerequest.DefaultGetPrivilegedAccessGroupAssignmentScheduleRequestOperationOptions())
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
				// Even after a removal request (especially Denied/Failed/Canceled), independently
				// confirm absence twice before dropping state; revoke strictly if active.
				return confirmAssignmentScheduleAbsentOrRevoke(ctx, metadata, scheduleClient, requestClient, *resourceId, model)
			}
			if latestStatus == PrivilegedAccessGroupScheduleRequestStatusGranted {
				// "Granted" means approved but provisioning may still be in flight; wait until it
				// either provisions (then revoke strictly without 400-verify) or fails/expires.
				var shouldRevoke bool
				reqID := stable.NewIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequestID(*latest.Id)
				if waitErr := consistency.WaitUntil(ctx, schedulePollInitialDelay, schedulePollMaxDelay, func(ctx context.Context) (*bool, error) {
					getResp, getErr := scheduleClient.GetPrivilegedAccessGroupAssignmentSchedule(ctx, scheduleID, privilegedaccessgroupassignmentschedule.DefaultGetPrivilegedAccessGroupAssignmentScheduleOperationOptions())
					if getErr == nil && getResp.Model != nil {
						if isInactiveScheduleStatus(getResp.Model.Status.GetOrZero()) {
							return pointer.To(true), nil
						}
						shouldRevoke = true
						return pointer.To(true), nil
					}
					reqResp, reqErr := requestClient.GetPrivilegedAccessGroupAssignmentScheduleRequest(ctx, reqID, privilegedaccessgroupassignmentschedulerequest.DefaultGetPrivilegedAccessGroupAssignmentScheduleRequestOperationOptions())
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
					return revokeAndVerifyAssignmentSchedule(ctx, scheduleClient, requestClient, *resourceId, model, false)
				}
				return metadata.MarkAsGone(resourceId)
			}
			if latestStatus == PrivilegedAccessGroupScheduleRequestStatusProvisioned || latestStatus == PrivilegedAccessGroupScheduleRequestStatusScheduleCreated {
				// Guard against the visibility race where the schedule just transitioned to Provisioned/ScheduleCreated.
				return revokeAndVerifyAssignmentSchedule(ctx, scheduleClient, requestClient, *resourceId, model, true)
			}
			if !isPendingScheduleRequestStatus(latestStatus) {
				return confirmAssignmentScheduleAbsentOrRevoke(ctx, metadata, scheduleClient, requestClient, *resourceId, model)
			}

			reqID := stable.NewIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequestID(*latest.Id)
			cancelResp, cancelErr := requestClient.CancelPrivilegedAccessGroupAssignmentScheduleRequest(ctx, reqID, privilegedaccessgroupassignmentschedulerequest.DefaultCancelPrivilegedAccessGroupAssignmentScheduleRequestOperationOptions())
			if cancelErr != nil {
				if response.WasNotFound(cancelResp.HttpResponse) {
					// Confirm the schedule did not transition to provisioned during the cancel race.
					recheckResp, recheckErr := scheduleClient.GetPrivilegedAccessGroupAssignmentSchedule(ctx, scheduleID, privilegedaccessgroupassignmentschedule.DefaultGetPrivilegedAccessGroupAssignmentScheduleOperationOptions())
					if recheckErr != nil && !response.WasNotFound(recheckResp.HttpResponse) {
						return fmt.Errorf("re-checking %s after cancel 404: %v", scheduleID, recheckErr)
					}
					if recheckResp.Model != nil && !response.WasNotFound(recheckResp.HttpResponse) {
						if isInactiveScheduleStatus(recheckResp.Model.Status.GetOrZero()) {
							return metadata.MarkAsGone(resourceId)
						}
						return revokeAndVerifyAssignmentSchedule(ctx, scheduleClient, requestClient, *resourceId, model, false)
					}
					return metadata.MarkAsGone(resourceId)
				}
				return fmt.Errorf("canceling %s: %v", reqID, cancelErr)
			}

			// Confirm the schedule did not materialize during the cancel race window.
			postCancelResp, postCancelErr := scheduleClient.GetPrivilegedAccessGroupAssignmentSchedule(ctx, scheduleID, privilegedaccessgroupassignmentschedule.DefaultGetPrivilegedAccessGroupAssignmentScheduleOperationOptions())
			if postCancelErr == nil && postCancelResp.Model != nil && !isInactiveScheduleStatus(postCancelResp.Model.Status.GetOrZero()) {
				return revokeAndVerifyAssignmentSchedule(ctx, scheduleClient, requestClient, *resourceId, model, false)
			}

			return nil
		},
	}
}

// waitForAssignmentScheduleMatch polls until the target schedule reflects model,
// checking the submitted request by UUID on retries to detect asynchronous failures
// or transitions to PendingApproval immediately.
func waitForAssignmentScheduleMatch(
	ctx context.Context,
	scheduleClient *privilegedaccessgroupassignmentschedule.PrivilegedAccessGroupAssignmentScheduleClient,
	requestClient *privilegedaccessgroupassignmentschedulerequest.PrivilegedAccessGroupAssignmentScheduleRequestClient,
	resourceId *parse.PrivilegedAccessGroupScheduleId,
	request *stable.PrivilegedAccessGroupAssignmentScheduleRequest,
	model PrivilegedAccessGroupScheduleModel,
	expirationConfigured bool,
	startDateCheck bool,
) (*stable.PrivilegedAccessGroupAssignmentSchedule, *stable.PrivilegedAccessGroupAssignmentScheduleRequest, error) {
	id := stable.NewIdentityGovernancePrivilegedAccessGroupAssignmentScheduleID(resourceId.ID())
	var verifiedSchedule *stable.PrivilegedAccessGroupAssignmentSchedule
	finalReq := request
	attempt := 0
	requestConfirmed := request == nil || request.Id == nil || *request.Id == "" || isConfirmedScheduleRequestStatus(pointer.From(request.Status))

	err := consistency.WaitUntil(ctx, schedulePollInitialDelay, schedulePollMaxDelay, func(ctx context.Context) (*bool, error) {
		attempt++

		// When the request was accepted asynchronously (e.g. PendingProvisioning /
		// PendingScheduleCreation), confirm the request UUID itself transitioned to
		// Provisioned/Granted/ScheduleCreated before trusting an already-matching
		// schedule (prevents reporting success on denied metadata-only updates).
		if !requestConfirmed {
			reqID := stable.NewIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequestID(*request.Id)
			reqResp, reqErr := requestClient.GetPrivilegedAccessGroupAssignmentScheduleRequest(ctx, reqID, privilegedaccessgroupassignmentschedulerequest.DefaultGetPrivilegedAccessGroupAssignmentScheduleRequestOperationOptions())
			if reqErr != nil && !response.WasNotFound(reqResp.HttpResponse) {
				return nil, fmt.Errorf("checking assignment schedule request %s: %+v", *request.Id, reqErr)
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

		getResp, err := scheduleClient.GetPrivilegedAccessGroupAssignmentSchedule(ctx, id, privilegedaccessgroupassignmentschedule.DefaultGetPrivilegedAccessGroupAssignmentScheduleOperationOptions())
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

		// After the first miss/stale read, inspect the submitted request by UUID so
		// asynchronous Failed/Denied/Canceled or PendingApproval states surface immediately.
		if attempt >= 2 && request != nil && request.Id != nil && *request.Id != "" {
			reqID := stable.NewIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequestID(*request.Id)
			reqResp, reqErr := requestClient.GetPrivilegedAccessGroupAssignmentScheduleRequest(ctx, reqID, privilegedaccessgroupassignmentschedulerequest.DefaultGetPrivilegedAccessGroupAssignmentScheduleRequestOperationOptions())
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

func revokeAndVerifyAssignmentSchedule(
	ctx context.Context,
	scheduleClient *privilegedaccessgroupassignmentschedule.PrivilegedAccessGroupAssignmentScheduleClient,
	requestClient *privilegedaccessgroupassignmentschedulerequest.PrivilegedAccessGroupAssignmentScheduleRequestClient,
	id parse.PrivilegedAccessGroupScheduleId,
	model PrivilegedAccessGroupScheduleModel,
	allowBadRequestVerify bool,
) error {
	principalID := model.PrincipalId
	request := stable.PrivilegedAccessGroupAssignmentScheduleRequest{
		AccessId:    stable.PrivilegedAccessGroupRelationships(id.Relationship),
		PrincipalId: nullable.Value(principalID),
		GroupId:     nullable.Value(id.GroupId),
		Action:      pointer.To(stable.ScheduleRequestActions_AdminRemove),
	}

	scheduleID := stable.NewIdentityGovernancePrivilegedAccessGroupAssignmentScheduleID(id.ID())

	resp, err := requestClient.CreatePrivilegedAccessGroupAssignmentScheduleRequest(ctx, request, privilegedaccessgroupassignmentschedulerequest.DefaultCreatePrivilegedAccessGroupAssignmentScheduleRequestOperationOptions())
	if err != nil {
		if response.WasNotFound(resp.HttpResponse) || (allowBadRequestVerify && response.WasBadRequest(resp.HttpResponse) && isRemovalNotFoundError(resp.OData, err)) {
			// Require 2 consecutive live absence/inactive confirmations (including principal list
			// verification when principalId is known) before accepting 404 or not-found 400 as removed.
			statusCode := resp.HttpResponse.StatusCode
			if err := consistency.WaitUntilConsecutive(ctx, schedulePollInitialDelay, schedulePollMaxDelay, 2, func(ctx context.Context) (*bool, error) {
				verifyResp, verifyErr := scheduleClient.GetPrivilegedAccessGroupAssignmentSchedule(ctx, scheduleID, privilegedaccessgroupassignmentschedule.DefaultGetPrivilegedAccessGroupAssignmentScheduleOperationOptions())
				if verifyErr != nil && !response.WasNotFound(verifyResp.HttpResponse) {
					return nil, fmt.Errorf("verifying removal after %d for %s: %+v", statusCode, scheduleID, verifyErr)
				}
				if verifyErr == nil && verifyResp.Model != nil && !isInactiveScheduleStatus(verifyResp.Model.Status.GetOrZero()) {
					return nil, fmt.Errorf("removal request returned %d while assignment schedule %s remained active", statusCode, scheduleID)
				}
				if principalID != "" {
					listed, listErr := listAssignmentSchedulesByPrincipal(ctx, scheduleClient, principalID)
					if listErr == nil {
						for _, s := range listed {
							if strings.EqualFold(s.GroupId.GetOrZero(), id.GroupId) &&
								string(s.AccessId) == id.Relationship &&
								!isInactiveScheduleStatus(s.Status.GetOrZero()) {
								return nil, fmt.Errorf("removal request returned %d while assignment schedule %s remained active in principal listing", statusCode, pointer.From(s.Id))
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
		getResp, getErr := scheduleClient.GetPrivilegedAccessGroupAssignmentSchedule(ctx, scheduleID, privilegedaccessgroupassignmentschedule.DefaultGetPrivilegedAccessGroupAssignmentScheduleOperationOptions())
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
			reqID := stable.NewIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequestID(removeReqID)
			reqResp, reqErr := requestClient.GetPrivilegedAccessGroupAssignmentScheduleRequest(ctx, reqID, privilegedaccessgroupassignmentschedulerequest.DefaultGetPrivilegedAccessGroupAssignmentScheduleRequestOperationOptions())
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

func invalidateAssignmentRelatedCaches(c *clients.Client, groupID string) {
	if c == nil || groupID == "" {
		return
	}
	if c.Policies != nil {
		c.Policies.GroupPolicyCache.Invalidate(groupID)
	}
	if c.Groups != nil {
		c.Groups.GroupMemberIDCache.Invalidate(groupID)
	}
}

func resolveAssignmentTargetScheduleID(
	ctx context.Context,
	requestClient *privilegedaccessgroupassignmentschedulerequest.PrivilegedAccessGroupAssignmentScheduleRequestClient,
	request *stable.PrivilegedAccessGroupAssignmentScheduleRequest,
) (*parse.PrivilegedAccessGroupScheduleId, *stable.PrivilegedAccessGroupAssignmentScheduleRequest, error) {
	if raw := request.TargetScheduleId.GetOrZero(); raw != "" {
		id, err := parse.ParsePrivilegedAccessGroupScheduleID(raw)
		return id, request, err
	}
	if request.Id == nil || *request.Id == "" {
		return nil, request, fmt.Errorf("request ID is empty and targetScheduleId is missing")
	}

	reqID := stable.NewIdentityGovernancePrivilegedAccessGroupAssignmentScheduleRequestID(*request.Id)
	latestReq := request
	var resolved *parse.PrivilegedAccessGroupScheduleId
	err := consistency.WaitUntil(ctx, schedulePollInitialDelay, schedulePollMaxDelay, func(ctx context.Context) (*bool, error) {
		resp, getErr := requestClient.GetPrivilegedAccessGroupAssignmentScheduleRequest(ctx, reqID, privilegedaccessgroupassignmentschedulerequest.DefaultGetPrivilegedAccessGroupAssignmentScheduleRequestOperationOptions())
		if getErr != nil {
			if response.WasNotFound(resp.HttpResponse) {
				return pointer.To(false), nil
			}
			return nil, fmt.Errorf("polling assignment schedule request %s for targetScheduleId: %v", *request.Id, getErr)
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

// confirmAssignmentScheduleAbsentOrRevoke independently confirms absence via two
// consecutive direct-GET and principal-listing checks before marking a resource
// gone; if an active schedule reappears (e.g. after a transient 404 or Denied
// removal request), it revokes strictly instead of dropping state.
func confirmAssignmentScheduleAbsentOrRevoke(
	ctx context.Context,
	metadata sdk.ResourceMetaData,
	scheduleClient *privilegedaccessgroupassignmentschedule.PrivilegedAccessGroupAssignmentScheduleClient,
	requestClient *privilegedaccessgroupassignmentschedulerequest.PrivilegedAccessGroupAssignmentScheduleRequestClient,
	resourceId parse.PrivilegedAccessGroupScheduleId,
	model PrivilegedAccessGroupScheduleModel,
) error {
	scheduleID := stable.NewIdentityGovernancePrivilegedAccessGroupAssignmentScheduleID(resourceId.ID())
	err := consistency.WaitUntilConsecutive(ctx, schedulePollInitialDelay, schedulePollMaxDelay, 2, func(ctx context.Context) (*bool, error) {
		getResp, getErr := scheduleClient.GetPrivilegedAccessGroupAssignmentSchedule(ctx, scheduleID, privilegedaccessgroupassignmentschedule.DefaultGetPrivilegedAccessGroupAssignmentScheduleOperationOptions())
		if getErr != nil {
			if !response.WasNotFound(getResp.HttpResponse) {
				return nil, fmt.Errorf("confirming absence of %s: %+v", scheduleID, getErr)
			}
		} else if getResp.Model != nil && !isInactiveScheduleStatus(getResp.Model.Status.GetOrZero()) {
			return nil, errActiveScheduleFound
		}

		if model.PrincipalId != "" {
			live, listErr := listAssignmentSchedulesByPrincipal(ctx, scheduleClient, model.PrincipalId)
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
		return revokeAndVerifyAssignmentSchedule(ctx, scheduleClient, requestClient, resourceId, model, false)
	}
	if err != nil {
		return fmt.Errorf("confirming absence of assignment schedule %s before deletion: %v", resourceId.ID(), err)
	}
	return metadata.MarkAsGone(&resourceId)
}

func listAssignmentSchedulesByPrincipal(ctx context.Context, client *privilegedaccessgroupassignmentschedule.PrivilegedAccessGroupAssignmentScheduleClient, principalId string) (map[string]stable.PrivilegedAccessGroupAssignmentSchedule, error) {
	options := privilegedaccessgroupassignmentschedule.ListPrivilegedAccessGroupAssignmentSchedulesOperationOptions{
		Filter: pointer.To(fmt.Sprintf("principalId eq '%s'", odata.EscapeSingleQuote(principalId))),
		Select: &[]string{"id", "groupId", "principalId", "accessId", "status", "scheduleInfo"},
	}
	resp, err := client.ListPrivilegedAccessGroupAssignmentSchedules(ctx, options)
	if err != nil {
		return nil, err
	}
	out := make(map[string]stable.PrivilegedAccessGroupAssignmentSchedule)
	if resp.Model != nil {
		for _, item := range *resp.Model {
			if isScheduleModelComplete(pointer.From(item.Id), item.GroupId.GetOrZero(), item.PrincipalId.GetOrZero(), string(item.AccessId), &item.ScheduleInfo) {
				out[*item.Id] = item
			}
		}
	}
	return out, nil
}

func listAssignmentRequestsForSchedule(ctx context.Context, client *privilegedaccessgroupassignmentschedulerequest.PrivilegedAccessGroupAssignmentScheduleRequestClient, groupId, targetScheduleId string) ([]stable.PrivilegedAccessGroupAssignmentScheduleRequest, error) {
	options := privilegedaccessgroupassignmentschedulerequest.ListPrivilegedAccessGroupAssignmentScheduleRequestsOperationOptions{
		Filter: pointer.To(fmt.Sprintf("groupId eq '%s' and targetScheduleId eq '%s'", odata.EscapeSingleQuote(groupId), odata.EscapeSingleQuote(targetScheduleId))),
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

	// Only recover original ISO duration from a completed request that is consistent
	// with the returned schedule's effective span.
	if model.Duration == "" && request != nil && !isPendingScheduleRequestStatus(pointer.From(request.Status)) && !isInactiveScheduleStatus(pointer.From(request.Status)) && request.ScheduleInfo != nil && request.ScheduleInfo.Expiration != nil {
		if d := request.ScheduleInfo.Expiration.Duration.GetOrZero(); d != "" {
			if schedule == nil || durationMatchesScheduleSpan(d, model.StartDate, model.ExpirationDate) {
				model.Duration = d
			}
		}
	}
}
