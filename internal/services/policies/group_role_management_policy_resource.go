// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package policies

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-azure-helpers/lang/pointer"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/stable"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/policies/stable/rolemanagementpolicy"
	"github.com/hashicorp/go-azure-sdk/sdk/nullable"
	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/tf/pluginsdk"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/tf/validation"
	"github.com/hashicorp/terraform-provider-azuread/internal/sdk"
	"github.com/hashicorp/terraform-provider-azuread/internal/services/policies/parse"
)

type groupPolicyHandoffKey struct{}

type GroupRoleManagementPolicyModel struct {
	Description             string                                             `tfschema:"description"`
	DisplayName             string                                             `tfschema:"display_name"`
	GroupId                 string                                             `tfschema:"group_id"`
	RoleId                  string                                             `tfschema:"role_id"`
	ActiveAssignmentRules   []GroupRoleManagementPolicyActiveAssignmentRules   `tfschema:"active_assignment_rules"`
	EligibleAssignmentRules []GroupRoleManagementPolicyEligibleAssignmentRules `tfschema:"eligible_assignment_rules"`
	ActivationRules         []GroupRoleManagementPolicyActivationRules         `tfschema:"activation_rules"`
	NotificationRules       []GroupRoleManagementPolicyNotificationEvents      `tfschema:"notification_rules"`
}

type GroupRoleManagementPolicyActiveAssignmentRules struct {
	ExpirationRequired     bool   `tfschema:"expiration_required"`
	ExpireAfter            string `tfschema:"expire_after"`
	RequireJustification   bool   `tfschema:"require_justification"`
	RequireMultiFactorAuth bool   `tfschema:"require_multifactor_authentication"`
	RequireTicketInfo      bool   `tfschema:"require_ticket_info"`
}

type GroupRoleManagementPolicyEligibleAssignmentRules struct {
	ExpirationRequired bool   `tfschema:"expiration_required"`
	ExpireAfter        string `tfschema:"expire_after"`
}

type GroupRoleManagementPolicyActivationRules struct {
	ApprovalStages                  []GroupRoleManagementPolicyApprovalStage `tfschema:"approval_stage"`
	MaximumDuration                 string                                   `tfschema:"maximum_duration"`
	RequireApproval                 bool                                     `tfschema:"require_approval"`
	RequireConditionalAccessContext string                                   `tfschema:"required_conditional_access_authentication_context"`
	RequireJustification            bool                                     `tfschema:"require_justification"`
	RequireMultiFactorAuth          bool                                     `tfschema:"require_multifactor_authentication"`
	RequireTicketInfo               bool                                     `tfschema:"require_ticket_info"`
}

type GroupRoleManagementPolicyApprovalStage struct {
	PrimaryApprovers []GroupRoleManagementPolicyApprover `tfschema:"primary_approver"`
}

type GroupRoleManagementPolicyApprover struct {
	ID   string `tfschema:"object_id"`
	Type string `tfschema:"type"`
}

type GroupRoleManagementPolicyNotificationEvents struct {
	ActiveAssignments   []GroupRoleManagementPolicyNotificationRule `tfschema:"active_assignments"`
	EligibleActivations []GroupRoleManagementPolicyNotificationRule `tfschema:"eligible_activations"`
	EligibleAssignments []GroupRoleManagementPolicyNotificationRule `tfschema:"eligible_assignments"`
}

type GroupRoleManagementPolicyNotificationRule struct {
	AdminNotifications    []GroupRoleManagementPolicyNotificationSettings `tfschema:"admin_notifications"`
	ApproverNotifications []GroupRoleManagementPolicyNotificationSettings `tfschema:"approver_notifications"`
	AssigneeNotifications []GroupRoleManagementPolicyNotificationSettings `tfschema:"assignee_notifications"`
}

type GroupRoleManagementPolicyNotificationSettings struct {
	AdditionalRecipients []string `tfschema:"additional_recipients"`
	DefaultRecipients    bool     `tfschema:"default_recipients"`
	NotificationLevel    string   `tfschema:"notification_level"`
}

var _ sdk.ResourceWithUpdate = GroupRoleManagementPolicyResource{}

type GroupRoleManagementPolicyResource struct{}

func (r GroupRoleManagementPolicyResource) IDValidationFunc() pluginsdk.SchemaValidateFunc {
	return parse.ValidateRoleManagementPolicyID
}

func (r GroupRoleManagementPolicyResource) ResourceType() string {
	return "azuread_group_role_management_policy"
}

func (r GroupRoleManagementPolicyResource) ModelObject() interface{} {
	return &GroupRoleManagementPolicyModel{}
}

func (r GroupRoleManagementPolicyResource) Arguments() map[string]*pluginsdk.Schema {
	return map[string]*pluginsdk.Schema{
		"group_id": {
			Description:  "ID of the group to which this policy is assigned",
			Type:         pluginsdk.TypeString,
			Required:     true,
			ForceNew:     true,
			ValidateFunc: validation.IsUUID,
		},

		"role_id": {
			Description:  "The ID of the role of this policy to the group",
			Type:         pluginsdk.TypeString,
			Required:     true,
			ForceNew:     true,
			ValidateFunc: validation.StringInSlice(possibleValuesForRoleDefinitionId, false),
		},

		"eligible_assignment_rules": {
			Description: "The rules for eligible assignment of the policy",
			Type:        pluginsdk.TypeList,
			Optional:    true,
			Computed:    true,
			MaxItems:    1,
			Elem: &pluginsdk.Resource{
				Schema: map[string]*pluginsdk.Schema{
					"expiration_required": {
						Description: "Must the assignment have an expiry date",
						Type:        pluginsdk.TypeBool,
						Optional:    true,
						Computed:    true,
					},

					"expire_after": {
						Description:  "The duration after which assignments expire",
						Type:         pluginsdk.TypeString,
						Optional:     true,
						Computed:     true,
						ValidateFunc: validation.StringInSlice([]string{"P15D", "P30D", "P90D", "P180D", "P365D"}, false),
					},
				},
			},
		},

		"active_assignment_rules": {
			Description: "The rules for active assignment of the policy",
			Type:        pluginsdk.TypeList,
			Optional:    true,
			Computed:    true,
			MaxItems:    1,
			Elem: &pluginsdk.Resource{
				Schema: map[string]*pluginsdk.Schema{
					"expiration_required": {
						Description: "Must the assignment have an expiry date",
						Type:        pluginsdk.TypeBool,
						Optional:    true,
						Computed:    true,
					},

					"expire_after": {
						Description:  "The duration after which assignments expire",
						Type:         pluginsdk.TypeString,
						Optional:     true,
						Computed:     true,
						ValidateFunc: validation.StringInSlice([]string{"P15D", "P30D", "P90D", "P180D", "P365D"}, false),
					},

					"require_multifactor_authentication": {
						Description: "Whether multi-factor authentication is required to make an assignment",
						Type:        pluginsdk.TypeBool,
						Optional:    true,
						Computed:    true,
					},

					"require_justification": {
						Description: "Whether a justification is required to make an assignment",
						Type:        pluginsdk.TypeBool,
						Optional:    true,
						Computed:    true,
					},

					"require_ticket_info": {
						Description: "Whether ticket information is required to make an assignment",
						Type:        pluginsdk.TypeBool,
						Optional:    true,
						Computed:    true,
					},
				},
			},
		},

		"activation_rules": {
			Description: "The activation rules of the policy",
			Type:        pluginsdk.TypeList,
			Optional:    true,
			Computed:    true,
			MaxItems:    1,
			Elem: &pluginsdk.Resource{
				Schema: map[string]*pluginsdk.Schema{
					"maximum_duration": {
						Description: "The time after which the an activation can be valid for",
						Type:        pluginsdk.TypeString,
						Optional:    true,
						Computed:    true,
						ValidateFunc: validation.StringInSlice([]string{
							"PT30M", "PT1H", "PT1H30M", "PT2H", "PT2H30M", "PT3H", "PT3H30M", "PT4H", "PT4H30M", "PT5H", "PT5H30M", "PT6H",
							"PT6H30M", "PT7H", "PT7H30M", "PT8H", "PT8H30M", "PT9H", "PT9H30M", "PT10H", "PT10H30M", "PT11H", "PT11H30M", "PT12H",
							"PT12H30M", "PT13H", "PT13H30M", "PT14H", "PT14H30M", "PT15H", "PT15H30M", "PT16H", "PT16H30M", "PT17H", "PT17H30M", "PT18H",
							"PT18H30M", "PT19H", "PT19H30M", "PT20H", "PT20H30M", "PT21H", "PT21H30M", "PT22H", "PT22H30M", "PT23H", "PT23H30M", "P1D",
						}, false),
					},

					"require_approval": {
						Description: "Whether an approval is required for activation",
						Type:        pluginsdk.TypeBool,
						Optional:    true,
						Computed:    true,
					},

					"approval_stage": {
						Description: "The approval stages for the activation",
						Type:        pluginsdk.TypeList,
						Optional:    true,
						Computed:    true,
						MaxItems:    1,
						Elem: &pluginsdk.Resource{
							Schema: map[string]*pluginsdk.Schema{
								"primary_approver": {
									Description: "The IDs of the users or groups who can approve the activation",
									Type:        pluginsdk.TypeSet,
									Required:    true,
									MinItems:    1,
									Elem: &pluginsdk.Resource{
										Schema: map[string]*pluginsdk.Schema{
											"object_id": {
												Description:  "The ID of the object to act as an approver",
												Type:         pluginsdk.TypeString,
												Required:     true,
												ValidateFunc: validation.IsUUID,
											},

											"type": {
												Description:  "The type of object acting as an approver",
												Type:         pluginsdk.TypeString,
												Optional:     true,
												ValidateFunc: validation.StringInSlice([]string{"singleUser", "groupMembers"}, false),
											},
										},
									},
								},
							},
						},
					},

					"required_conditional_access_authentication_context": {
						Description:   "Whether a conditional access context is required during activation",
						Type:          pluginsdk.TypeString,
						Optional:      true,
						Computed:      true,
						ConflictsWith: []string{"activation_rules.0.require_multifactor_authentication"},
						ValidateFunc:  validation.StringIsNotEmpty,
					},

					"require_multifactor_authentication": {
						Description:   "Whether multi-factor authentication is required during activation",
						Type:          pluginsdk.TypeBool,
						Optional:      true,
						Computed:      true,
						ConflictsWith: []string{"activation_rules.0.required_conditional_access_authentication_context"},
					},

					"require_justification": {
						Description: "Whether a justification is required during activation",
						Type:        pluginsdk.TypeBool,
						Optional:    true,
						Computed:    true,
					},

					"require_ticket_info": {
						Description: "Whether ticket information is required during activation",
						Type:        pluginsdk.TypeBool,
						Optional:    true,
						Computed:    true,
					},
				},
			},
		},

		"notification_rules": {
			Description: "The notification rules of the policy",
			Type:        pluginsdk.TypeList,
			Optional:    true,
			Computed:    true,
			MaxItems:    1,
			Elem: &pluginsdk.Resource{
				Schema: map[string]*pluginsdk.Schema{
					"active_assignments": {
						Description: "Notifications about active assignments",
						Type:        pluginsdk.TypeList,
						Optional:    true,
						Computed:    true,
						MaxItems:    1,
						Elem: &pluginsdk.Resource{
							Schema: notificationRuleSchema(),
						},
					},
					"eligible_activations": {
						Description: "Notifications about activations of eligible assignments",
						Type:        pluginsdk.TypeList,
						Optional:    true,
						Computed:    true,
						MaxItems:    1,
						Elem: &pluginsdk.Resource{
							Schema: notificationRuleSchema(),
						},
					},
					"eligible_assignments": {
						Description: "Notifications about eligible assignments",
						Type:        pluginsdk.TypeList,
						Optional:    true,
						Computed:    true,
						MaxItems:    1,
						Elem: &pluginsdk.Resource{
							Schema: notificationRuleSchema(),
						},
					},
				},
			},
		},
	}
}

func (r GroupRoleManagementPolicyResource) Attributes() map[string]*pluginsdk.Schema {
	return map[string]*pluginsdk.Schema{
		"display_name": {
			Description: "The display name of the policy",
			Type:        pluginsdk.TypeString,
			Computed:    true,
		},

		"description": {
			Description: "Description of the policy",
			Type:        pluginsdk.TypeString,
			Computed:    true,
		},
	}
}

func (r GroupRoleManagementPolicyResource) Create() sdk.ResourceFunc {
	return sdk.ResourceFunc{
		Timeout: 5 * time.Minute,
		Func: func(ctx context.Context, metadata sdk.ResourceMetaData) error {
			client := metadata.Client.Policies.RoleManagementPolicyClient
			cache := metadata.Client.Policies.GroupPolicyCache

			var model GroupRoleManagementPolicyModel
			if err := metadata.Decode(&model); err != nil {
				return fmt.Errorf("decoding: %+v", err)
			}

			cache.Invalidate(model.GroupId)
			defer cache.Invalidate(model.GroupId)

			// Fetch the existing policy assignment and rules in a single expanded call
			// (polling with short backoff only if the group's default policy is not yet provisioned).
			current, err := waitForExpandedGroupPolicy(ctx, metadata, model.GroupId, model.RoleId, nil)
			if err != nil {
				return fmt.Errorf("retrieving existing policy: %v", err)
			}

			policyUpdate, err := buildPolicyForUpdate(pointer.To(metadata), current.Policy, true)
			if err != nil {
				return fmt.Errorf("building update request: %v", err)
			}

			intendedRules := pointer.From(policyUpdate.Rules)
			if len(intendedRules) == 0 || policyMatchesRules(current.Policy, intendedRules) {
				metadata.SetID(current.PolicyID)
				metadata.SetOperationValue(groupPolicyHandoffKey{}, current)
				return nil
			}

			id := stable.NewPolicyRoleManagementPolicyID(current.PolicyID.ID())
			if _, err = client.UpdateRoleManagementPolicy(ctx, id, *policyUpdate, rolemanagementpolicy.DefaultUpdateRoleManagementPolicyOperationOptions()); err != nil {
				return fmt.Errorf("creating %s: %v", id, err)
			}

			// Re-resolve the assignment (policy ID can change on modification) and verify intended rules.
			verified, err := waitForExpandedGroupPolicy(ctx, metadata, model.GroupId, model.RoleId, func(candidate *expandedGroupPolicy) bool {
				return policyMatchesRules(candidate.Policy, intendedRules)
			})
			if err != nil {
				return fmt.Errorf("verifying created policy: %v", err)
			}

			metadata.SetID(verified.PolicyID)
			metadata.SetOperationValue(groupPolicyHandoffKey{}, verified)

			return nil
		},
	}
}

func (r GroupRoleManagementPolicyResource) Read() sdk.ResourceFunc {
	return sdk.ResourceFunc{
		Timeout: 5 * time.Minute,
		Func: func(ctx context.Context, metadata sdk.ResourceMetaData) error {
			policyId, err := parse.ParseRoleManagementPolicyID(metadata.ResourceData.Id())
			if err != nil {
				return fmt.Errorf("parsing policy ID: %v", err)
			}

			var model GroupRoleManagementPolicyModel
			if err = metadata.Decode(&model); err != nil {
				return fmt.Errorf("decoding: %+v", err)
			}

			var resolved *expandedGroupPolicy
			if handedOff, ok := metadata.ConsumeOperationValue(groupPolicyHandoffKey{}); ok {
				if v, ok := handedOff.(*expandedGroupPolicy); ok && v != nil {
					resolved = v
				}
			}

			if resolved == nil {
				if model.RoleId != "" {
					var exists bool
					resolved, exists, err = fetchExpandedGroupPolicyCached(ctx, metadata, policyId.ScopeId, model.RoleId)
					if err != nil {
						return fmt.Errorf("retrieving %s: %v", policyId.ID(), err)
					}
					if !exists {
						return fmt.Errorf("retrieving %s: expected 1 assignment, got 0", policyId.ID())
					}
					if !strings.EqualFold(resolved.PolicyID.ID(), policyId.ID()) {
						// Confirm an apparent policy ID change via an uncached lookup so a stale
						// cached ID (e.g. from before PIM onboarding) cannot overwrite a newer ID.
						metadata.Client.Policies.GroupPolicyCache.Invalidate(policyId.ScopeId)
						fresh, freshExists, freshErr := fetchExpandedGroupPolicy(ctx, metadata, policyId.ScopeId, model.RoleId)
						if freshErr != nil {
							return fmt.Errorf("confirming policy ID change for %s: %v", policyId.ID(), freshErr)
						}
						if !freshExists {
							return fmt.Errorf("retrieving %s: expected 1 assignment, got 0", policyId.ID())
						}
						resolved = fresh
						if !strings.EqualFold(resolved.PolicyID.ID(), policyId.ID()) {
							metadata.SetID(resolved.PolicyID)
						}
					}
				} else {
					resolved, err = fetchExpandedGroupPolicyByPolicyID(ctx, metadata, policyId)
					if err != nil {
						return err
					}
				}
			}

			policy := resolved.Policy
			assignment := resolved.Assignment

			model.Description = pointer.From(policy.Description)
			model.DisplayName = pointer.From(policy.DisplayName)
			model.GroupId = policy.ScopeId
			model.RoleId = assignment.RoleDefinitionId.GetOrZero()

			if len(model.EligibleAssignmentRules) == 0 {
				model.EligibleAssignmentRules = make([]GroupRoleManagementPolicyEligibleAssignmentRules, 1)
			}
			if len(model.ActiveAssignmentRules) == 0 {
				model.ActiveAssignmentRules = make([]GroupRoleManagementPolicyActiveAssignmentRules, 1)
			}
			if len(model.ActivationRules) == 0 {
				model.ActivationRules = make([]GroupRoleManagementPolicyActivationRules, 1)
			}
			if len(model.NotificationRules) == 0 {
				model.NotificationRules = make([]GroupRoleManagementPolicyNotificationEvents, 1)
			}
			if len(model.NotificationRules[0].EligibleActivations) == 0 {
				model.NotificationRules[0].EligibleActivations = make([]GroupRoleManagementPolicyNotificationRule, 1)
			}
			if len(model.NotificationRules[0].ActiveAssignments) == 0 {
				model.NotificationRules[0].ActiveAssignments = make([]GroupRoleManagementPolicyNotificationRule, 1)
			}
			if len(model.NotificationRules[0].EligibleAssignments) == 0 {
				model.NotificationRules[0].EligibleAssignments = make([]GroupRoleManagementPolicyNotificationRule, 1)
			}

			if policy.Rules != nil {
				for _, rule := range *policy.Rules {
					switch pointer.From(rule.UnifiedRoleManagementPolicyRule().Id) {
					case "Approval_EndUser_Assignment":
						approvalRule, ok := rule.(stable.UnifiedRoleManagementPolicyApprovalRule)
						if !ok {
							return fmt.Errorf("unexpected type for Approval_EndUser_Assignment rule: %T", rule)
						}
						primaryApprovers := make([]GroupRoleManagementPolicyApprover, 0)

						if approvalRule.Setting != nil {
							model.ActivationRules[0].RequireApproval = approvalRule.Setting.IsApprovalRequired.GetOrZero()
							if approvalRule.Setting.ApprovalStages != nil && len(*approvalRule.Setting.ApprovalStages) > 0 {
								if approvers := (*approvalRule.Setting.ApprovalStages)[0].PrimaryApprovers; approvers != nil {
									for _, approver := range *approvers {
										odataType := pointer.From(approver.SubjectSet().ODataType)
										switch odataType {
										case "#microsoft.graph.singleUser":
											u, ok := approver.(stable.SingleUser)
											if !ok {
												return fmt.Errorf("unexpected singleUser approver type: %T", approver)
											}
											primaryApprovers = append(primaryApprovers, GroupRoleManagementPolicyApprover{
												ID:   u.UserId.GetOrZero(),
												Type: "singleUser",
											})
										case "#microsoft.graph.groupMembers":
											g, ok := approver.(stable.GroupMembers)
											if !ok {
												return fmt.Errorf("unexpected groupMembers approver type: %T", approver)
											}
											primaryApprovers = append(primaryApprovers, GroupRoleManagementPolicyApprover{
												ID:   g.GroupId.GetOrZero(),
												Type: "groupMembers",
											})
										default:
											return fmt.Errorf("unknown approver type: %s", odataType)
										}
									}
								}
							}
						}

						model.ActivationRules[0].ApprovalStages = []GroupRoleManagementPolicyApprovalStage{{PrimaryApprovers: primaryApprovers}}

					case "AuthenticationContext_EndUser_Assignment":
						model.ActivationRules[0].RequireConditionalAccessContext = ""
						authCtxRule, ok := rule.(stable.UnifiedRoleManagementPolicyAuthenticationContextRule)
						if !ok {
							return fmt.Errorf("unexpected type for AuthenticationContext_EndUser_Assignment rule: %T", rule)
						}
						if authCtxRule.IsEnabled.GetOrZero() && authCtxRule.ClaimValue.GetOrZero() != "" {
							model.ActivationRules[0].RequireConditionalAccessContext = authCtxRule.ClaimValue.GetOrZero()
						}

					case "Enablement_Admin_Assignment":
						model.ActiveAssignmentRules[0].RequireMultiFactorAuth = false
						model.ActiveAssignmentRules[0].RequireJustification = false
						model.ActiveAssignmentRules[0].RequireTicketInfo = false

						if enablementRule, ok := rule.(stable.UnifiedRoleManagementPolicyEnablementRule); ok && enablementRule.EnabledRules != nil {
							for _, enabledRule := range *enablementRule.EnabledRules {
								switch enabledRule {
								case "MultiFactorAuthentication":
									model.ActiveAssignmentRules[0].RequireMultiFactorAuth = true
								case "Justification":
									model.ActiveAssignmentRules[0].RequireJustification = true
								case "Ticketing":
									model.ActiveAssignmentRules[0].RequireTicketInfo = true
								}
							}
						}

					case "Enablement_EndUser_Assignment":
						model.ActivationRules[0].RequireMultiFactorAuth = false
						model.ActivationRules[0].RequireJustification = false
						model.ActivationRules[0].RequireTicketInfo = false

						if enablementRule, ok := rule.(stable.UnifiedRoleManagementPolicyEnablementRule); ok && enablementRule.EnabledRules != nil {
							for _, enabledRule := range *enablementRule.EnabledRules {
								switch enabledRule {
								case "MultiFactorAuthentication":
									model.ActivationRules[0].RequireMultiFactorAuth = true
								case "Justification":
									model.ActivationRules[0].RequireJustification = true
								case "Ticketing":
									model.ActivationRules[0].RequireTicketInfo = true
								}
							}
						}

					case "Expiration_Admin_Eligibility":
						expRule, ok := rule.(stable.UnifiedRoleManagementPolicyExpirationRule)
						if !ok {
							return fmt.Errorf("unexpected type for Expiration_Admin_Eligibility rule: %T", rule)
						}
						model.EligibleAssignmentRules[0].ExpirationRequired = expRule.IsExpirationRequired.GetOrZero()
						model.EligibleAssignmentRules[0].ExpireAfter = expRule.MaximumDuration.GetOrZero()

					case "Expiration_Admin_Assignment":
						expRule, ok := rule.(stable.UnifiedRoleManagementPolicyExpirationRule)
						if !ok {
							return fmt.Errorf("unexpected type for Expiration_Admin_Assignment rule: %T", rule)
						}
						model.ActiveAssignmentRules[0].ExpirationRequired = expRule.IsExpirationRequired.GetOrZero()
						model.ActiveAssignmentRules[0].ExpireAfter = expRule.MaximumDuration.GetOrZero()

					case "Expiration_EndUser_Assignment":
						expRule, ok := rule.(stable.UnifiedRoleManagementPolicyExpirationRule)
						if !ok {
							return fmt.Errorf("unexpected type for Expiration_EndUser_Assignment rule: %T", rule)
						}
						model.ActivationRules[0].MaximumDuration = expRule.MaximumDuration.GetOrZero()

					case "Notification_Admin_Admin_Assignment":
						notifRule, ok := rule.(stable.UnifiedRoleManagementPolicyNotificationRule)
						if !ok {
							return fmt.Errorf("unexpected type for Notification_Admin_Admin_Assignment rule: %T", rule)
						}
						model.NotificationRules[0].ActiveAssignments[0].AdminNotifications = []GroupRoleManagementPolicyNotificationSettings{
							flattenNotificationSettings(notifRule),
						}

					case "Notification_Admin_Admin_Eligibility":
						notifRule, ok := rule.(stable.UnifiedRoleManagementPolicyNotificationRule)
						if !ok {
							return fmt.Errorf("unexpected type for Notification_Admin_Admin_Eligibility rule: %T", rule)
						}
						model.NotificationRules[0].EligibleAssignments[0].AdminNotifications = []GroupRoleManagementPolicyNotificationSettings{
							flattenNotificationSettings(notifRule),
						}

					case "Notification_Admin_EndUser_Assignment":
						notifRule, ok := rule.(stable.UnifiedRoleManagementPolicyNotificationRule)
						if !ok {
							return fmt.Errorf("unexpected type for Notification_Admin_EndUser_Assignment rule: %T", rule)
						}
						model.NotificationRules[0].EligibleActivations[0].AdminNotifications = []GroupRoleManagementPolicyNotificationSettings{
							flattenNotificationSettings(notifRule),
						}

					case "Notification_Approver_Admin_Assignment":
						notifRule, ok := rule.(stable.UnifiedRoleManagementPolicyNotificationRule)
						if !ok {
							return fmt.Errorf("unexpected type for Notification_Approver_Admin_Assignment rule: %T", rule)
						}
						model.NotificationRules[0].ActiveAssignments[0].ApproverNotifications = []GroupRoleManagementPolicyNotificationSettings{
							flattenNotificationSettings(notifRule),
						}

					case "Notification_Approver_Admin_Eligibility":
						notifRule, ok := rule.(stable.UnifiedRoleManagementPolicyNotificationRule)
						if !ok {
							return fmt.Errorf("unexpected type for Notification_Approver_Admin_Eligibility rule: %T", rule)
						}
						model.NotificationRules[0].EligibleAssignments[0].ApproverNotifications = []GroupRoleManagementPolicyNotificationSettings{
							flattenNotificationSettings(notifRule),
						}

					case "Notification_Approver_EndUser_Assignment":
						notifRule, ok := rule.(stable.UnifiedRoleManagementPolicyNotificationRule)
						if !ok {
							return fmt.Errorf("unexpected type for Notification_Approver_EndUser_Assignment rule: %T", rule)
						}
						model.NotificationRules[0].EligibleActivations[0].ApproverNotifications = []GroupRoleManagementPolicyNotificationSettings{
							flattenNotificationSettings(notifRule),
						}

					case "Notification_Requestor_Admin_Assignment":
						notifRule, ok := rule.(stable.UnifiedRoleManagementPolicyNotificationRule)
						if !ok {
							return fmt.Errorf("unexpected type for Notification_Requestor_Admin_Assignment rule: %T", rule)
						}
						model.NotificationRules[0].ActiveAssignments[0].AssigneeNotifications = []GroupRoleManagementPolicyNotificationSettings{
							flattenNotificationSettings(notifRule),
						}

					case "Notification_Requestor_Admin_Eligibility":
						notifRule, ok := rule.(stable.UnifiedRoleManagementPolicyNotificationRule)
						if !ok {
							return fmt.Errorf("unexpected type for Notification_Requestor_Admin_Eligibility rule: %T", rule)
						}
						model.NotificationRules[0].EligibleAssignments[0].AssigneeNotifications = []GroupRoleManagementPolicyNotificationSettings{
							flattenNotificationSettings(notifRule),
						}

					case "Notification_Requestor_EndUser_Assignment":
						notifRule, ok := rule.(stable.UnifiedRoleManagementPolicyNotificationRule)
						if !ok {
							return fmt.Errorf("unexpected type for Notification_Requestor_EndUser_Assignment rule: %T", rule)
						}
						model.NotificationRules[0].EligibleActivations[0].AssigneeNotifications = []GroupRoleManagementPolicyNotificationSettings{
							flattenNotificationSettings(notifRule),
						}
					}
				}
			}

			return metadata.Encode(&model)
		},
	}
}

func (r GroupRoleManagementPolicyResource) Update() sdk.ResourceFunc {
	return sdk.ResourceFunc{
		Timeout: 5 * time.Minute,
		Func: func(ctx context.Context, metadata sdk.ResourceMetaData) error {
			client := metadata.Client.Policies.RoleManagementPolicyClient
			cache := metadata.Client.Policies.GroupPolicyCache

			// Preserve prior state if Update fails or verification times out.
			metadata.ResourceData.Partial(true)

			policyId, err := parse.ParseRoleManagementPolicyID(metadata.ResourceData.Id())
			if err != nil {
				return fmt.Errorf("parsing policy ID: %v", err)
			}

			var model GroupRoleManagementPolicyModel
			if err = metadata.Decode(&model); err != nil {
				return fmt.Errorf("decoding: %+v", err)
			}

			cache.Invalidate(policyId.ScopeId)
			defer cache.Invalidate(policyId.ScopeId)

			current, exists, err := fetchExpandedGroupPolicy(ctx, metadata, policyId.ScopeId, model.RoleId)
			if err != nil {
				return fmt.Errorf("retrieving %s: %v", policyId.ID(), err)
			}
			if !exists {
				return fmt.Errorf("retrieving %s: expected 1 assignment, got 0", policyId.ID())
			}

			policyUpdate, err := buildPolicyForUpdate(pointer.To(metadata), current.Policy, false)
			if err != nil {
				return fmt.Errorf("building update request: %v", err)
			}

			intendedRules := pointer.From(policyUpdate.Rules)
			if len(intendedRules) == 0 || policyMatchesRules(current.Policy, intendedRules) {
				metadata.SetID(current.PolicyID)
				metadata.ResourceData.Partial(false)
				metadata.SetOperationValue(groupPolicyHandoffKey{}, current)
				return nil
			}

			id := stable.NewPolicyRoleManagementPolicyID(current.PolicyID.ID())
			if _, err = client.UpdateRoleManagementPolicy(ctx, id, *policyUpdate, rolemanagementpolicy.DefaultUpdateRoleManagementPolicyOperationOptions()); err != nil {
				return fmt.Errorf("updating %s: %v", id, err)
			}

			// Re-resolve the assignment (policy ID can change on modification) and verify intended rules.
			verified, err := waitForExpandedGroupPolicy(ctx, metadata, model.GroupId, model.RoleId, func(candidate *expandedGroupPolicy) bool {
				return policyMatchesRules(candidate.Policy, intendedRules)
			})
			if err != nil {
				return fmt.Errorf("verifying updated policy: %v", err)
			}

			metadata.SetID(verified.PolicyID)
			metadata.ResourceData.Partial(false)
			metadata.SetOperationValue(groupPolicyHandoffKey{}, verified)

			return nil
		},
	}
}

func (r GroupRoleManagementPolicyResource) Delete() sdk.ResourceFunc {
	return sdk.ResourceFunc{
		Timeout: 5 * time.Minute,
		Func: func(ctx context.Context, metadata sdk.ResourceMetaData) error {
			// Policy cannot be destroyed, so this is a noop
			return nil
		},
	}
}

// attrConfiguredInRawConfig walks a dot-separated Terraform attribute path (e.g.
// "active_assignment_rules.0.expiration_required") in ResourceData.GetRawConfig()
// so Create can distinguish an explicit false/empty config value from an omitted one.
func attrConfiguredInRawConfig(d *pluginsdk.ResourceData, path string) (configured bool, available bool) {
	raw := d.GetRawConfig()
	if raw == cty.NilVal || raw.IsNull() || !raw.IsKnown() || !raw.Type().IsObjectType() {
		return false, false
	}

	cur := raw
	for _, seg := range strings.Split(path, ".") {
		if cur.IsNull() || !cur.IsKnown() {
			return false, true
		}
		ty := cur.Type()
		switch {
		case ty.IsObjectType():
			if !ty.HasAttribute(seg) {
				return false, true
			}
			cur = cur.GetAttr(seg)
		case ty.IsListType() || ty.IsTupleType():
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= cur.LengthInt() {
				return false, true
			}
			cur = cur.Index(cty.NumberIntVal(int64(idx)))
		default:
			return false, true
		}
	}

	if cur.IsNull() || !cur.IsKnown() {
		return false, true
	}
	// Nested HCL blocks decode as empty lists when omitted; Set attributes (like
	// additional_recipients) decode as Null when omitted and non-null empty Set when explicitly cleared.
	if cur.Type().IsListType() || cur.Type().IsTupleType() {
		return cur.LengthInt() > 0, true
	}
	return true, true
}

func shouldApplyPolicyAttrs(d *pluginsdk.ResourceData, isCreate bool, blockPath string, paths ...string) bool {
	anyRawAvailable := false
	for _, p := range paths {
		if d.HasChange(p) {
			return true
		}
		if isCreate {
			if configured, available := attrConfiguredInRawConfig(d, p); available {
				anyRawAvailable = true
				if configured {
					return true
				}
			}
		}
	}
	// When GetRawConfig is unavailable (e.g. legacy SDK v2 Apply without cty raw config),
	// fall back to checking whether the enclosing rule block itself was configured on Create.
	if isCreate && !anyRawAvailable && blockPath != "" && d.HasChange(blockPath) {
		return true
	}
	return false
}

func attrShouldApply(d *pluginsdk.ResourceData, isCreate bool, blockPath, path string) bool {
	if d.HasChange(path) {
		return true
	}
	if isCreate {
		if configured, available := attrConfiguredInRawConfig(d, path); available {
			return configured
		}
		if blockPath != "" && d.HasChange(blockPath) {
			return true
		}
	}
	return false
}

// mergeEnablementRules merges only the individually configured/changed enablement
// booleans into existingRules, preserving omitted attributes and any unrecognized
// Graph enablement tokens.
func mergeEnablementRules(
	existingRules *[]string,
	applyMFA, wantMFA bool,
	applyJustification, wantJustification bool,
	applyTicket, wantTicket bool,
) []string {
	present := make(map[string]bool)
	extra := make([]string, 0)
	if existingRules != nil {
		for _, tok := range *existingRules {
			switch tok {
			case "MultiFactorAuthentication", "Justification", "Ticketing":
				present[tok] = true
			default:
				if tok != "" {
					extra = append(extra, tok)
				}
			}
		}
	}
	if applyMFA {
		present["MultiFactorAuthentication"] = wantMFA
	}
	if applyJustification {
		present["Justification"] = wantJustification
	}
	if applyTicket {
		present["Ticketing"] = wantTicket
	}
	out := make([]string, 0, len(extra)+3)
	if present["MultiFactorAuthentication"] {
		out = append(out, "MultiFactorAuthentication")
	}
	if present["Justification"] {
		out = append(out, "Justification")
	}
	if present["Ticketing"] {
		out = append(out, "Ticketing")
	}
	out = append(out, extra...)
	return out
}

func buildPolicyForUpdate(metadata *sdk.ResourceMetaData, policy *stable.UnifiedRoleManagementPolicy, isCreate bool) (*stable.UnifiedRoleManagementPolicy, error) {
	var model GroupRoleManagementPolicyModel
	if err := metadata.Decode(&model); err != nil {
		return nil, fmt.Errorf("decoding: %+v", err)
	}

	// Take the slice of rules and convert it to a map with the ID as the key
	policyRules := make(map[string]stable.UnifiedRoleManagementPolicyRule)
	for _, rule := range pointer.From(policy.Rules) {
		id := rule.UnifiedRoleManagementPolicyRule().Id
		if id == nil {
			continue
		}
		policyRules[*id] = rule
	}
	updatedRules := make([]stable.UnifiedRoleManagementPolicyRule, 0)
	d := metadata.ResourceData

	if len(model.EligibleAssignmentRules) > 0 && shouldApplyPolicyAttrs(d, isCreate, "eligible_assignment_rules", "eligible_assignment_rules.0.expiration_required", "eligible_assignment_rules.0.expire_after") {
		rule := stable.UnifiedRoleManagementPolicyExpirationRule{
			Id: pointer.To("Expiration_Admin_Eligibility"),
		}
		existingRule, hasExisting := policyRules["Expiration_Admin_Eligibility"].(stable.UnifiedRoleManagementPolicyExpirationRule)
		if hasExisting {
			rule.Target = existingRule.Target
			rule.IsExpirationRequired = existingRule.IsExpirationRequired
			rule.MaximumDuration = existingRule.MaximumDuration
		}
		if attrShouldApply(d, isCreate, "eligible_assignment_rules", "eligible_assignment_rules.0.expiration_required") {
			rule.IsExpirationRequired = nullable.Value(model.EligibleAssignmentRules[0].ExpirationRequired)
		} else if !hasExisting || !existingRule.IsExpirationRequired.IsSet() {
			return nil, fmt.Errorf("existing expiration rule %q is missing or incomplete; refusing to patch without explicit expiration_required", "Expiration_Admin_Eligibility")
		}
		if attrShouldApply(d, isCreate, "eligible_assignment_rules", "eligible_assignment_rules.0.expire_after") && model.EligibleAssignmentRules[0].ExpireAfter != "" {
			rule.MaximumDuration = nullable.Value(model.EligibleAssignmentRules[0].ExpireAfter)
		}

		updatedRules = append(updatedRules, rule)
	}

	if len(model.ActiveAssignmentRules) > 0 && shouldApplyPolicyAttrs(d, isCreate, "active_assignment_rules",
		"active_assignment_rules.0.require_multifactor_authentication",
		"active_assignment_rules.0.require_justification",
		"active_assignment_rules.0.require_ticket_info",
	) {
		var existingEnabled *[]string
		rule := stable.UnifiedRoleManagementPolicyEnablementRule{
			Id: pointer.To("Enablement_Admin_Assignment"),
		}
		if existingRule, ok := policyRules["Enablement_Admin_Assignment"].(stable.UnifiedRoleManagementPolicyEnablementRule); ok {
			rule.Target = existingRule.Target
			existingEnabled = existingRule.EnabledRules
		}
		applyMFA := attrShouldApply(d, isCreate, "active_assignment_rules", "active_assignment_rules.0.require_multifactor_authentication")
		applyJust := attrShouldApply(d, isCreate, "active_assignment_rules", "active_assignment_rules.0.require_justification")
		applyTicket := attrShouldApply(d, isCreate, "active_assignment_rules", "active_assignment_rules.0.require_ticket_info")
		if !(applyMFA && applyJust && applyTicket) && existingEnabled == nil {
			return nil, fmt.Errorf("existing enablement rule %q is missing or has nil enabledRules; refusing to patch partial enablement controls", "Enablement_Admin_Assignment")
		}
		enabledRules := mergeEnablementRules(
			existingEnabled,
			applyMFA,
			model.ActiveAssignmentRules[0].RequireMultiFactorAuth,
			applyJust,
			model.ActiveAssignmentRules[0].RequireJustification,
			applyTicket,
			model.ActiveAssignmentRules[0].RequireTicketInfo,
		)
		rule.EnabledRules = &enabledRules

		updatedRules = append(updatedRules, rule)
	}

	if len(model.ActiveAssignmentRules) > 0 && shouldApplyPolicyAttrs(d, isCreate, "active_assignment_rules",
		"active_assignment_rules.0.expiration_required",
		"active_assignment_rules.0.expire_after",
	) {
		rule := stable.UnifiedRoleManagementPolicyExpirationRule{
			Id: pointer.To("Expiration_Admin_Assignment"),
		}
		existingRule, hasExisting := policyRules["Expiration_Admin_Assignment"].(stable.UnifiedRoleManagementPolicyExpirationRule)
		if hasExisting {
			rule.Target = existingRule.Target
			rule.IsExpirationRequired = existingRule.IsExpirationRequired
			rule.MaximumDuration = existingRule.MaximumDuration
		}
		if attrShouldApply(d, isCreate, "active_assignment_rules", "active_assignment_rules.0.expiration_required") {
			rule.IsExpirationRequired = nullable.Value(model.ActiveAssignmentRules[0].ExpirationRequired)
		} else if !hasExisting || !existingRule.IsExpirationRequired.IsSet() {
			return nil, fmt.Errorf("existing expiration rule %q is missing or incomplete; refusing to patch without explicit expiration_required", "Expiration_Admin_Assignment")
		}
		if attrShouldApply(d, isCreate, "active_assignment_rules", "active_assignment_rules.0.expire_after") && model.ActiveAssignmentRules[0].ExpireAfter != "" {
			rule.MaximumDuration = nullable.Value(model.ActiveAssignmentRules[0].ExpireAfter)
		}

		updatedRules = append(updatedRules, rule)
	}

	if len(model.ActivationRules) > 0 && shouldApplyPolicyAttrs(d, isCreate, "", "activation_rules.0.maximum_duration") {
		rule := stable.UnifiedRoleManagementPolicyExpirationRule{
			Id:              pointer.To("Expiration_EndUser_Assignment"),
			MaximumDuration: nullable.Value(model.ActivationRules[0].MaximumDuration),
		}

		if existingRule, ok := policyRules["Expiration_EndUser_Assignment"].(stable.UnifiedRoleManagementPolicyExpirationRule); ok {
			rule.Target = existingRule.Target
			rule.IsExpirationRequired = existingRule.IsExpirationRequired
		}

		updatedRules = append(updatedRules, rule)
	}

	if len(model.ActivationRules) > 0 && shouldApplyPolicyAttrs(d, isCreate, "", "activation_rules.0.require_approval", "activation_rules.0.approval_stage") {
		rule := stable.UnifiedRoleManagementPolicyApprovalRule{
			Id:      pointer.To("Approval_EndUser_Assignment"),
			Setting: &stable.ApprovalSettings{},
		}

		existingRule, hasExisting := policyRules["Approval_EndUser_Assignment"].(stable.UnifiedRoleManagementPolicyApprovalRule)
		if hasExisting {
			rule.Target = existingRule.Target

			if existingRule.Setting != nil {
				rule.Setting.IsApprovalRequired = existingRule.Setting.IsApprovalRequired
				rule.Setting.ApprovalStages = existingRule.Setting.ApprovalStages
			}
		}

		if attrShouldApply(d, isCreate, "", "activation_rules.0.require_approval") {
			rule.Setting.IsApprovalRequired = nullable.Value(model.ActivationRules[0].RequireApproval)
		} else if !hasExisting || existingRule.Setting == nil || !existingRule.Setting.IsApprovalRequired.IsSet() {
			return nil, fmt.Errorf("existing approval rule %q is missing or incomplete; refusing to patch without explicit require_approval", "Approval_EndUser_Assignment")
		}

		applyStages := shouldApplyPolicyAttrs(d, isCreate, "", "activation_rules.0.approval_stage")
		if rule.Setting.IsApprovalRequired.GetOrZero() && applyStages && len(model.ActivationRules[0].ApprovalStages) != 1 {
			return nil, fmt.Errorf("require_approval is true, but no approval_stages are provided")
		}
		if rule.Setting.IsApprovalRequired.GetOrZero() && !applyStages && (rule.Setting.ApprovalStages == nil || len(*rule.Setting.ApprovalStages) == 0) && len(model.ActivationRules[0].ApprovalStages) != 1 {
			return nil, fmt.Errorf("require_approval is true, but no approval_stages are provided")
		}

		if applyStages {
			approvalStages := make([]stable.UnifiedApprovalStage, 0)

			for _, stage := range model.ActivationRules[0].ApprovalStages {
				primaryApprovers := make([]stable.SubjectSet, 0)

				for _, approver := range stage.PrimaryApprovers {
					switch approver.Type {
					case "singleUser":
						primaryApprovers = append(primaryApprovers, stable.SingleUser{
							UserId: nullable.Value(approver.ID),
						})
					case "groupMembers":
						primaryApprovers = append(primaryApprovers, stable.GroupMembers{
							GroupId: nullable.Value(approver.ID),
						})
					}
				}

				approvalStages = append(approvalStages, stable.UnifiedApprovalStage{
					PrimaryApprovers: &primaryApprovers,
				})
			}

			rule.Setting.ApprovalStages = &approvalStages
		}

		updatedRules = append(updatedRules, rule)
	}

	if len(model.ActivationRules) > 0 && shouldApplyPolicyAttrs(d, isCreate, "", "activation_rules.0.required_conditional_access_authentication_context") {
		rule := stable.UnifiedRoleManagementPolicyAuthenticationContextRule{
			Id:         pointer.To("AuthenticationContext_EndUser_Assignment"),
			IsEnabled:  nullable.Value(model.ActivationRules[0].RequireConditionalAccessContext != ""),
			ClaimValue: nullable.NoZero(model.ActivationRules[0].RequireConditionalAccessContext),
		}

		if existingRule, ok := policyRules["AuthenticationContext_EndUser_Assignment"].(stable.UnifiedRoleManagementPolicyAuthenticationContextRule); ok {
			rule.Target = existingRule.Target
		}

		updatedRules = append(updatedRules, rule)
	}

	if len(model.ActivationRules) > 0 && shouldApplyPolicyAttrs(d, isCreate, "",
		"activation_rules.0.require_multifactor_authentication",
		"activation_rules.0.require_justification",
		"activation_rules.0.require_ticket_info",
	) {
		var existingEnabled *[]string
		rule := stable.UnifiedRoleManagementPolicyEnablementRule{
			Id: pointer.To("Enablement_EndUser_Assignment"),
		}
		if existingRule, ok := policyRules["Enablement_EndUser_Assignment"].(stable.UnifiedRoleManagementPolicyEnablementRule); ok {
			rule.Target = existingRule.Target
			existingEnabled = existingRule.EnabledRules
		}
		applyMFA := attrShouldApply(d, isCreate, "", "activation_rules.0.require_multifactor_authentication")
		applyJust := attrShouldApply(d, isCreate, "", "activation_rules.0.require_justification")
		applyTicket := attrShouldApply(d, isCreate, "", "activation_rules.0.require_ticket_info")
		if !(applyMFA && applyJust && applyTicket) && existingEnabled == nil {
			return nil, fmt.Errorf("existing enablement rule %q is missing or has nil enabledRules; refusing to patch partial enablement controls", "Enablement_EndUser_Assignment")
		}
		enabledRules := mergeEnablementRules(
			existingEnabled,
			applyMFA,
			model.ActivationRules[0].RequireMultiFactorAuth,
			applyJust,
			model.ActivationRules[0].RequireJustification,
			applyTicket,
			model.ActivationRules[0].RequireTicketInfo,
		)
		rule.EnabledRules = &enabledRules

		updatedRules = append(updatedRules, rule)
	}

	if len(model.NotificationRules) > 0 {
		notif := model.NotificationRules[0]

		if len(notif.EligibleAssignments) > 0 && len(notif.EligibleAssignments[0].AdminNotifications) > 0 &&
			shouldApplyPolicyAttrs(d, isCreate, "", "notification_rules.0.eligible_assignments.0.admin_notifications") {
			updatedRules = append(updatedRules, expandNotificationSettings(
				"Notification_Admin_Admin_Eligibility",
				policyRules,
				notif.EligibleAssignments[0].AdminNotifications[0],
				"Admin",
				attrShouldApply(d, isCreate, "", "notification_rules.0.eligible_assignments.0.admin_notifications.0.additional_recipients"),
			))
		}

		if len(notif.ActiveAssignments) > 0 && len(notif.ActiveAssignments[0].AdminNotifications) > 0 &&
			shouldApplyPolicyAttrs(d, isCreate, "", "notification_rules.0.active_assignments.0.admin_notifications") {
			updatedRules = append(updatedRules, expandNotificationSettings(
				"Notification_Admin_Admin_Assignment",
				policyRules,
				notif.ActiveAssignments[0].AdminNotifications[0],
				"Admin",
				attrShouldApply(d, isCreate, "", "notification_rules.0.active_assignments.0.admin_notifications.0.additional_recipients"),
			))
		}

		if len(notif.EligibleActivations) > 0 && len(notif.EligibleActivations[0].AdminNotifications) > 0 &&
			shouldApplyPolicyAttrs(d, isCreate, "", "notification_rules.0.eligible_activations.0.admin_notifications") {
			updatedRules = append(updatedRules, expandNotificationSettings(
				"Notification_Admin_EndUser_Assignment",
				policyRules,
				notif.EligibleActivations[0].AdminNotifications[0],
				"Admin",
				attrShouldApply(d, isCreate, "", "notification_rules.0.eligible_activations.0.admin_notifications.0.additional_recipients"),
			))
		}

		if len(notif.EligibleAssignments) > 0 && len(notif.EligibleAssignments[0].ApproverNotifications) > 0 &&
			shouldApplyPolicyAttrs(d, isCreate, "", "notification_rules.0.eligible_assignments.0.approver_notifications") {
			updatedRules = append(updatedRules, expandNotificationSettings(
				"Notification_Approver_Admin_Eligibility",
				policyRules,
				notif.EligibleAssignments[0].ApproverNotifications[0],
				"Approver",
				attrShouldApply(d, isCreate, "", "notification_rules.0.eligible_assignments.0.approver_notifications.0.additional_recipients"),
			))
		}

		if len(notif.ActiveAssignments) > 0 && len(notif.ActiveAssignments[0].ApproverNotifications) > 0 &&
			shouldApplyPolicyAttrs(d, isCreate, "", "notification_rules.0.active_assignments.0.approver_notifications") {
			updatedRules = append(updatedRules, expandNotificationSettings(
				"Notification_Approver_Admin_Assignment",
				policyRules,
				notif.ActiveAssignments[0].ApproverNotifications[0],
				"Approver",
				attrShouldApply(d, isCreate, "", "notification_rules.0.active_assignments.0.approver_notifications.0.additional_recipients"),
			))
		}

		if len(notif.EligibleActivations) > 0 && len(notif.EligibleActivations[0].ApproverNotifications) > 0 &&
			shouldApplyPolicyAttrs(d, isCreate, "", "notification_rules.0.eligible_activations.0.approver_notifications") {
			updatedRules = append(updatedRules,
				expandNotificationSettings(
					"Notification_Approver_EndUser_Assignment",
					policyRules,
					notif.EligibleActivations[0].ApproverNotifications[0],
					"Approver",
					attrShouldApply(d, isCreate, "", "notification_rules.0.eligible_activations.0.approver_notifications.0.additional_recipients"),
				))
		}

		if len(notif.EligibleAssignments) > 0 && len(notif.EligibleAssignments[0].AssigneeNotifications) > 0 &&
			shouldApplyPolicyAttrs(d, isCreate, "", "notification_rules.0.eligible_assignments.0.assignee_notifications") {
			updatedRules = append(updatedRules, expandNotificationSettings(
				"Notification_Requestor_Admin_Eligibility",
				policyRules,
				notif.EligibleAssignments[0].AssigneeNotifications[0],
				"Requestor",
				attrShouldApply(d, isCreate, "", "notification_rules.0.eligible_assignments.0.assignee_notifications.0.additional_recipients"),
			))
		}

		if len(notif.ActiveAssignments) > 0 && len(notif.ActiveAssignments[0].AssigneeNotifications) > 0 &&
			shouldApplyPolicyAttrs(d, isCreate, "", "notification_rules.0.active_assignments.0.assignee_notifications") {
			updatedRules = append(updatedRules, expandNotificationSettings(
				"Notification_Requestor_Admin_Assignment",
				policyRules,
				notif.ActiveAssignments[0].AssigneeNotifications[0],
				"Requestor",
				attrShouldApply(d, isCreate, "", "notification_rules.0.active_assignments.0.assignee_notifications.0.additional_recipients"),
			))
		}

		if len(notif.EligibleActivations) > 0 && len(notif.EligibleActivations[0].AssigneeNotifications) > 0 &&
			shouldApplyPolicyAttrs(d, isCreate, "", "notification_rules.0.eligible_activations.0.assignee_notifications") {
			updatedRules = append(updatedRules, expandNotificationSettings(
				"Notification_Requestor_EndUser_Assignment",
				policyRules,
				notif.EligibleActivations[0].AssigneeNotifications[0],
				"Requestor",
				attrShouldApply(d, isCreate, "", "notification_rules.0.eligible_activations.0.assignee_notifications.0.additional_recipients"),
			))
		}
	}

	return &stable.UnifiedRoleManagementPolicy{
		Id:        policy.Id,
		Rules:     pointer.To(updatedRules),
		ScopeId:   model.GroupId,
		ScopeType: "Group",
	}, nil
}

func expandNotificationSettings(ruleId string, policyRules map[string]stable.UnifiedRoleManagementPolicyRule, data GroupRoleManagementPolicyNotificationSettings, recipientType string, applyRecipients bool) stable.UnifiedRoleManagementPolicyNotificationRule {
	recipients := data.AdditionalRecipients
	var target *stable.UnifiedRoleManagementPolicyRuleTarget
	if existingRule, ok := policyRules[ruleId].(stable.UnifiedRoleManagementPolicyNotificationRule); ok {
		target = existingRule.Target
		if !applyRecipients && existingRule.NotificationRecipients != nil {
			recipients = *existingRule.NotificationRecipients
		}
	}

	return stable.UnifiedRoleManagementPolicyNotificationRule{
		Id:                         pointer.To(ruleId),
		IsDefaultRecipientsEnabled: nullable.Value(data.DefaultRecipients),
		NotificationLevel:          nullable.Value(data.NotificationLevel),
		NotificationRecipients:     pointer.To(recipients),
		NotificationType:           nullable.Value("Email"),
		RecipientType:              nullable.Value(recipientType),
		Target:                     target,
	}
}

func flattenNotificationSettings(rule stable.UnifiedRoleManagementPolicyNotificationRule) GroupRoleManagementPolicyNotificationSettings {
	return GroupRoleManagementPolicyNotificationSettings{
		NotificationLevel:    rule.NotificationLevel.GetOrZero(),
		DefaultRecipients:    rule.IsDefaultRecipientsEnabled.GetOrZero(),
		AdditionalRecipients: pointer.From(rule.NotificationRecipients),
	}
}

func notificationRuleSchema() map[string]*pluginsdk.Schema {
	return map[string]*pluginsdk.Schema{
		"admin_notifications": {
			Description: "Admin notification settings",
			Type:        pluginsdk.TypeList,
			Optional:    true,
			Computed:    true,
			MaxItems:    1,
			Elem: &pluginsdk.Resource{
				Schema: notificationSettingsSchema(),
			},
		},
		"approver_notifications": {
			Description: "Approver notification settings",
			Type:        pluginsdk.TypeList,
			Optional:    true,
			Computed:    true,
			MaxItems:    1,
			Elem: &pluginsdk.Resource{
				Schema: notificationSettingsSchema(),
			},
		},
		"assignee_notifications": {
			Description: "Assignee notification settings",
			Type:        pluginsdk.TypeList,
			Optional:    true,
			Computed:    true,
			MaxItems:    1,
			Elem: &pluginsdk.Resource{
				Schema: notificationSettingsSchema(),
			},
		},
	}
}

func notificationSettingsSchema() map[string]*pluginsdk.Schema {
	return map[string]*pluginsdk.Schema{
		"notification_level": {
			Description:  "What level of notifications are sent",
			Type:         pluginsdk.TypeString,
			Required:     true,
			ValidateFunc: validation.StringInSlice([]string{"All", "Critical"}, false),
		},
		"default_recipients": {
			Description: "Whether the default recipients are notified",
			Type:        pluginsdk.TypeBool,
			Required:    true,
		},
		"additional_recipients": {
			Description: "The additional recipients to notify",
			Type:        pluginsdk.TypeSet,
			Optional:    true,
			Computed:    true,
			Elem: &pluginsdk.Schema{
				Type: pluginsdk.TypeString,
			},
		},
	}
}
