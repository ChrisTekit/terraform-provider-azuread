// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package policies

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-azure-helpers/lang/pointer"
	"github.com/hashicorp/go-azure-helpers/lang/response"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/stable"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/policies/stable/authenticationstrengthpolicycombinationconfiguration"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/policies/stable/rolemanagementpolicy"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/policies/stable/rolemanagementpolicyassignment"
	"github.com/hashicorp/go-azure-sdk/sdk/odata"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/consistency"
	"github.com/hashicorp/terraform-provider-azuread/internal/sdk"
	"github.com/hashicorp/terraform-provider-azuread/internal/services/policies/parse"
)

const (
	policyPollInitialDelay = 500 * time.Millisecond
	policyPollMaxDelay     = 5 * time.Second
)

type expandedGroupPolicy struct {
	PolicyID   *parse.RoleManagementPolicyId
	Assignment *stable.UnifiedRoleManagementPolicyAssignment
	Policy     *stable.UnifiedRoleManagementPolicy
}

// fetchExpandedGroupPolicy resolves the group's role management policy assignment
// and its expanded policy + rules in a single Microsoft Graph request, falling back
// to an explicit GetRoleManagementPolicy call only if the nested expansion is incomplete.
func fetchExpandedGroupPolicy(ctx context.Context, metadata sdk.ResourceMetaData, scopeId, roleDefinitionId string) (*expandedGroupPolicy, bool, error) {
	assignmentClient := metadata.Client.Policies.RoleManagementPolicyAssignmentClient

	options := rolemanagementpolicyassignment.ListRoleManagementPolicyAssignmentsOperationOptions{
		Filter: pointer.To(fmt.Sprintf("scopeType eq 'Group' and scopeId eq '%s' and roleDefinitionId eq '%s'", odata.EscapeSingleQuote(scopeId), odata.EscapeSingleQuote(roleDefinitionId))),
		Expand: &odata.Expand{
			Relationship: "policy($expand=rules)",
		},
	}

	resp, err := assignmentClient.ListRoleManagementPolicyAssignments(ctx, options)
	if err != nil {
		return nil, false, fmt.Errorf("could not list existing policy assignments: %v", err)
	}

	assignments := resp.Model
	if assignments == nil {
		return nil, false, fmt.Errorf("could not list existing policy assignments: model was nil")
	}

	if len(*assignments) == 0 {
		return nil, false, nil
	}

	if len(*assignments) != 1 {
		return nil, false, fmt.Errorf("got the wrong number of policy assignments: expected 1, got %d", len(*assignments))
	}

	assignment := (*assignments)[0]
	if !strings.EqualFold(assignment.ScopeId, scopeId) || assignment.RoleDefinitionId.GetOrZero() != roleDefinitionId {
		return nil, false, fmt.Errorf("policy assignment mismatch: expected group %q role %q, got group %q role %q", scopeId, roleDefinitionId, assignment.ScopeId, assignment.RoleDefinitionId.GetOrZero())
	}

	result, err := finalizeExpandedGroupPolicy(ctx, metadata, assignment)
	if err != nil {
		return nil, false, err
	}
	return result, true, nil
}

// fetchExpandedGroupPolicyCached resolves a group's role management policy using
// the provider-local GroupPolicyCache (listing all role assignments for the group
// once with $expand=policy($expand=rules) so member + owner + data-source reads
// share a single Graph call). Unexpected absence falls back to a direct uncached lookup.
func fetchExpandedGroupPolicyCached(ctx context.Context, metadata sdk.ResourceMetaData, scopeId, roleDefinitionId string) (*expandedGroupPolicy, bool, error) {
	cache := metadata.Client.Policies.GroupPolicyCache
	if cache == nil {
		return fetchExpandedGroupPolicy(ctx, metadata, scopeId, roleDefinitionId)
	}

	assignmentClient := metadata.Client.Policies.RoleManagementPolicyAssignmentClient
	cached, found, err := cache.Get(ctx, scopeId, roleDefinitionId, func(ctx context.Context) (map[string]stable.UnifiedRoleManagementPolicyAssignment, error) {
		options := rolemanagementpolicyassignment.ListRoleManagementPolicyAssignmentsOperationOptions{
			Filter: pointer.To(fmt.Sprintf("scopeType eq 'Group' and scopeId eq '%s'", odata.EscapeSingleQuote(scopeId))),
			Expand: &odata.Expand{
				Relationship: "policy($expand=rules)",
			},
		}
		resp, listErr := assignmentClient.ListRoleManagementPolicyAssignments(ctx, options)
		if listErr != nil {
			return nil, fmt.Errorf("could not list existing policy assignments: %v", listErr)
		}
		if resp.Model == nil {
			return nil, fmt.Errorf("could not list existing policy assignments: model was nil")
		}
		byRole := make(map[string]stable.UnifiedRoleManagementPolicyAssignment, len(*resp.Model))
		for _, a := range *resp.Model {
			if !strings.EqualFold(a.ScopeId, scopeId) {
				continue
			}
			if role := a.RoleDefinitionId.GetOrZero(); role != "" {
				byRole[role] = a
			}
		}
		return byRole, nil
	})
	if err != nil {
		return nil, false, err
	}
	if !found {
		return fetchExpandedGroupPolicy(ctx, metadata, scopeId, roleDefinitionId)
	}

	result, err := finalizeExpandedGroupPolicy(ctx, metadata, cached)
	if err != nil {
		return nil, false, err
	}
	return result, true, nil
}

// fetchExpandedGroupPolicyByPolicyID resolves a group role management policy when
// the role_id is unknown (e.g., terraform import) by listing the group's assignments
// with nested policy/rules expansion and matching the exact policy ID.
func fetchExpandedGroupPolicyByPolicyID(ctx context.Context, metadata sdk.ResourceMetaData, policyId *parse.RoleManagementPolicyId) (*expandedGroupPolicy, error) {
	assignmentClient := metadata.Client.Policies.RoleManagementPolicyAssignmentClient

	options := rolemanagementpolicyassignment.ListRoleManagementPolicyAssignmentsOperationOptions{
		Filter: pointer.To(fmt.Sprintf("scopeType eq 'Group' and scopeId eq '%s'", odata.EscapeSingleQuote(policyId.ScopeId))),
		Expand: &odata.Expand{
			Relationship: "policy($expand=rules)",
		},
	}

	resp, err := assignmentClient.ListRoleManagementPolicyAssignments(ctx, options)
	if err != nil {
		return nil, fmt.Errorf("listing policy assignments for group %q: %v", policyId.ScopeId, err)
	}
	if resp.Model == nil {
		return nil, fmt.Errorf("listing policy assignments for group %q: model was nil", policyId.ScopeId)
	}

	var matched *stable.UnifiedRoleManagementPolicyAssignment
	for i := range *resp.Model {
		candidate := (*resp.Model)[i]
		if strings.EqualFold(pointer.From(candidate.PolicyId), policyId.ID()) {
			matched = &candidate
			break
		}
		if candidate.Id != nil {
			if parsed, parseErr := parse.ParseRoleManagementPolicyAssignmentID(*candidate.Id); parseErr == nil {
				if strings.EqualFold(parse.NewRoleManagementPolicyID(parsed.ScopeType, parsed.ScopeId, parsed.PolicyId).ID(), policyId.ID()) {
					matched = &candidate
					break
				}
			}
		}
	}

	if matched == nil {
		return nil, fmt.Errorf("retrieving %s: expected 1 assignment, got 0", policyId.ID())
	}

	return finalizeExpandedGroupPolicy(ctx, metadata, *matched)
}

func finalizeExpandedGroupPolicy(ctx context.Context, metadata sdk.ResourceMetaData, assignment stable.UnifiedRoleManagementPolicyAssignment) (*expandedGroupPolicy, error) {
	var parsedPolicyID *parse.RoleManagementPolicyId
	if assignment.Id != nil && *assignment.Id != "" {
		assignmentId, err := parse.ParseRoleManagementPolicyAssignmentID(*assignment.Id)
		if err != nil {
			return nil, fmt.Errorf("parsing policy assignment ID: %v", err)
		}
		parsedPolicyID = parse.NewRoleManagementPolicyID(assignmentId.ScopeType, assignmentId.ScopeId, assignmentId.PolicyId)
	} else if assignment.PolicyId != nil && *assignment.PolicyId != "" {
		var err error
		parsedPolicyID, err = parse.ParseRoleManagementPolicyID(*assignment.PolicyId)
		if err != nil {
			return nil, fmt.Errorf("parsing policy ID: %v", err)
		}
	} else {
		return nil, fmt.Errorf("policy assignment returned neither id nor policyId")
	}

	policy := assignment.Policy
	if !expandedPolicyRulesComplete(policy) {
		// Fall back to direct expanded policy read if the nested expansion was omitted, empty,
		// or missing @odata.type discriminators for managed rules.
		id := stable.NewPolicyRoleManagementPolicyID(parsedPolicyID.ID())
		policyResp, err := metadata.Client.Policies.RoleManagementPolicyClient.GetRoleManagementPolicy(ctx, id, rolemanagementpolicy.GetRoleManagementPolicyOperationOptions{
			Expand: &odata.Expand{
				Relationship: "*",
			},
		})
		if err != nil {
			return nil, fmt.Errorf("retrieving %s: %v", id, err)
		}
		if policyResp.Model == nil {
			return nil, fmt.Errorf("retrieving %s: API error, model was nil", id)
		}
		policy = policyResp.Model
	}

	assignmentCopy := assignment
	return &expandedGroupPolicy{
		PolicyID:   parsedPolicyID,
		Assignment: &assignmentCopy,
		Policy:     policy,
	}, nil
}

// waitForExpandedGroupPolicy waits until the group's role management policy assignment
// is available and satisfies predicate (when non-nil), returning immediately on first match.
func waitForExpandedGroupPolicy(ctx context.Context, metadata sdk.ResourceMetaData, scopeId, roleDefinitionId string, predicate func(*expandedGroupPolicy) bool) (*expandedGroupPolicy, error) {
	var found *expandedGroupPolicy
	err := consistency.WaitUntil(ctx, policyPollInitialDelay, policyPollMaxDelay, func(ctx context.Context) (*bool, error) {
		res, exists, err := fetchExpandedGroupPolicy(ctx, metadata, scopeId, roleDefinitionId)
		if err != nil {
			return nil, err
		}
		if !exists {
			return pointer.To(false), nil
		}
		if predicate != nil && !predicate(res) {
			return pointer.To(false), nil
		}
		found = res
		return pointer.To(true), nil
	})
	if err != nil {
		return nil, fmt.Errorf("waiting for policy assignment for group %q role %q: %v", scopeId, roleDefinitionId, err)
	}
	return found, nil
}

// policyMatchesRules verifies that every rule in intended is reflected in policy.Rules.
func policyMatchesRules(policy *stable.UnifiedRoleManagementPolicy, intended []stable.UnifiedRoleManagementPolicyRule) bool {
	if len(intended) == 0 {
		return true
	}
	if policy == nil || policy.Rules == nil {
		return false
	}

	actualByID := make(map[string]stable.UnifiedRoleManagementPolicyRule, len(*policy.Rules))
	for _, r := range *policy.Rules {
		if id := r.UnifiedRoleManagementPolicyRule().Id; id != nil {
			actualByID[*id] = r
		}
	}

	for _, want := range intended {
		id := pointer.From(want.UnifiedRoleManagementPolicyRule().Id)
		got, ok := actualByID[id]
		if !ok {
			return false
		}
		if !policyRuleMatches(got, want) {
			return false
		}
	}
	return true
}

func policyRuleMatches(got, want stable.UnifiedRoleManagementPolicyRule) bool {
	switch w := want.(type) {
	case stable.UnifiedRoleManagementPolicyExpirationRule:
		g, ok := got.(stable.UnifiedRoleManagementPolicyExpirationRule)
		if !ok {
			return false
		}
		if w.IsExpirationRequired.IsSet() {
			if !g.IsExpirationRequired.IsSet() || g.IsExpirationRequired.GetOrZero() != w.IsExpirationRequired.GetOrZero() {
				return false
			}
		}
		if w.MaximumDuration.IsSet() && w.MaximumDuration.GetOrZero() != "" {
			// When expiration is explicitly disabled, Graph may clear or omit maximumDuration.
			if w.IsExpirationRequired.IsSet() && !w.IsExpirationRequired.GetOrZero() && g.MaximumDuration.GetOrZero() == "" {
				return true
			}
			if !g.MaximumDuration.IsSet() || !iso8601DurationsEqual(g.MaximumDuration.GetOrZero(), w.MaximumDuration.GetOrZero()) {
				return false
			}
		}
		return true

	case stable.UnifiedRoleManagementPolicyEnablementRule:
		g, ok := got.(stable.UnifiedRoleManagementPolicyEnablementRule)
		if !ok {
			return false
		}
		return stringSlicesEqualUnordered(pointer.From(g.EnabledRules), pointer.From(w.EnabledRules))

	case stable.UnifiedRoleManagementPolicyApprovalRule:
		g, ok := got.(stable.UnifiedRoleManagementPolicyApprovalRule)
		if !ok {
			return false
		}
		if w.Setting == nil {
			return true
		}
		if g.Setting == nil {
			return false
		}
		if w.Setting.IsApprovalRequired.IsSet() {
			if !g.Setting.IsApprovalRequired.IsSet() || g.Setting.IsApprovalRequired.GetOrZero() != w.Setting.IsApprovalRequired.GetOrZero() {
				return false
			}
		}
		// Skip stage comparison when approval is disabled (avoids timing out on
		// copied existing non-user/group approvers such as requestorManager/sponsors).
		if w.Setting.ApprovalStages != nil && (!w.Setting.IsApprovalRequired.IsSet() || w.Setting.IsApprovalRequired.GetOrZero()) {
			if !approvalStagesEqual(g.Setting.ApprovalStages, w.Setting.ApprovalStages) {
				return false
			}
		}
		return true

	case stable.UnifiedRoleManagementPolicyAuthenticationContextRule:
		g, ok := got.(stable.UnifiedRoleManagementPolicyAuthenticationContextRule)
		if !ok {
			return false
		}
		if w.IsEnabled.IsSet() {
			if !g.IsEnabled.IsSet() || g.IsEnabled.GetOrZero() != w.IsEnabled.GetOrZero() {
				return false
			}
		}
		if w.IsEnabled.GetOrZero() && g.ClaimValue.GetOrZero() != w.ClaimValue.GetOrZero() {
			return false
		}
		return true

	case stable.UnifiedRoleManagementPolicyNotificationRule:
		g, ok := got.(stable.UnifiedRoleManagementPolicyNotificationRule)
		if !ok {
			return false
		}
		if w.IsDefaultRecipientsEnabled.IsSet() {
			if !g.IsDefaultRecipientsEnabled.IsSet() || g.IsDefaultRecipientsEnabled.GetOrZero() != w.IsDefaultRecipientsEnabled.GetOrZero() {
				return false
			}
		}
		if w.NotificationLevel.IsSet() {
			if !g.NotificationLevel.IsSet() || g.NotificationLevel.GetOrZero() != w.NotificationLevel.GetOrZero() {
				return false
			}
		}
		if w.NotificationType.IsSet() && w.NotificationType.GetOrZero() != "" {
			if g.NotificationType.IsSet() && g.NotificationType.GetOrZero() != w.NotificationType.GetOrZero() {
				return false
			}
		}
		if w.RecipientType.IsSet() && w.RecipientType.GetOrZero() != "" {
			if g.RecipientType.IsSet() && g.RecipientType.GetOrZero() != w.RecipientType.GetOrZero() {
				return false
			}
		}
		if !stringSlicesEqualFoldUnordered(pointer.From(g.NotificationRecipients), pointer.From(w.NotificationRecipients)) {
			return false
		}
		return true
	}

	// Fail closed on unrecognized rule types so verification never accepts unverified rules.
	return false
}

func approvalStagesEqual(got, want *[]stable.UnifiedApprovalStage) bool {
	if want == nil {
		return true
	}
	if got == nil || len(*got) != len(*want) {
		return false
	}
	for i := range *want {
		gotKeys, okGot := subjectSetKeys((*got)[i].PrimaryApprovers)
		wantKeys, okWant := subjectSetKeys((*want)[i].PrimaryApprovers)
		if !okGot || !okWant || !stringSlicesEqualUnordered(gotKeys, wantKeys) {
			return false
		}
	}
	return true
}

func subjectSetKeys(approvers *[]stable.SubjectSet) ([]string, bool) {
	if approvers == nil {
		return nil, true
	}
	out := make([]string, 0, len(*approvers))
	for _, approver := range *approvers {
		switch a := approver.(type) {
		case stable.SingleUser:
			out = append(out, "singleUser:"+strings.ToLower(a.UserId.GetOrZero()))
		case stable.GroupMembers:
			out = append(out, "groupMembers:"+strings.ToLower(a.GroupId.GetOrZero()))
		default:
			return nil, false
		}
	}
	return out, true
}

func stringSlicesEqualUnordered(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ac := append([]string(nil), a...)
	bc := append([]string(nil), b...)
	sort.Strings(ac)
	sort.Strings(bc)
	for i := range ac {
		if ac[i] != bc[i] {
			return false
		}
	}
	return true
}

func stringSlicesEqualFoldUnordered(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ac := make([]string, len(a))
	bc := make([]string, len(b))
	for i := range a {
		ac[i] = strings.ToLower(strings.TrimSpace(a[i]))
		bc[i] = strings.ToLower(strings.TrimSpace(b[i]))
	}
	sort.Strings(ac)
	sort.Strings(bc)
	for i := range ac {
		if ac[i] != bc[i] {
			return false
		}
	}
	return true
}

func findCombinationConfiguration(ctx context.Context, client *authenticationstrengthpolicycombinationconfiguration.AuthenticationStrengthPolicyCombinationConfigurationClient, policyId stable.PolicyAuthenticationStrengthPolicyId, predicate func(stable.AuthenticationCombinationConfiguration) bool) (string, error) {
	resp, err := client.ListAuthenticationStrengthPolicyCombinationConfigurations(ctx, policyId, authenticationstrengthpolicycombinationconfiguration.DefaultListAuthenticationStrengthPolicyCombinationConfigurationsOperationOptions())
	if err != nil {
		if response.WasNotFound(resp.HttpResponse) {
			return "", nil
		}
		return "", err
	}

	if resp.Model == nil {
		return "", nil
	}

	for _, config := range *resp.Model {
		if predicate(config) {
			return pointer.From(config.AuthenticationCombinationConfiguration().Id), nil
		}
	}

	return "", nil
}

func waitForCombinationConfiguration(ctx context.Context, client *authenticationstrengthpolicycombinationconfiguration.AuthenticationStrengthPolicyCombinationConfigurationClient, id stable.PolicyAuthenticationStrengthPolicyIdCombinationConfigurationId) error {
	return consistency.WaitForUpdate(ctx, func(ctx context.Context) (*bool, error) {
		resp, err := client.GetAuthenticationStrengthPolicyCombinationConfiguration(ctx, id, authenticationstrengthpolicycombinationconfiguration.DefaultGetAuthenticationStrengthPolicyCombinationConfigurationOperationOptions())
		if err != nil {
			if response.WasNotFound(resp.HttpResponse) {
				return pointer.To(false), nil
			}
			return pointer.To(false), err
		}
		return pointer.To(true), nil
	})
}

func waitForCombinationConfigurationDeletion(ctx context.Context, client *authenticationstrengthpolicycombinationconfiguration.AuthenticationStrengthPolicyCombinationConfigurationClient, id stable.PolicyAuthenticationStrengthPolicyIdCombinationConfigurationId) error {
	return consistency.WaitForDeletion(ctx, func(ctx context.Context) (*bool, error) {
		resp, err := client.GetAuthenticationStrengthPolicyCombinationConfiguration(ctx, id, authenticationstrengthpolicycombinationconfiguration.DefaultGetAuthenticationStrengthPolicyCombinationConfigurationOperationOptions())
		if err != nil {
			if response.WasNotFound(resp.HttpResponse) {
				return pointer.To(false), nil
			}
			return nil, err
		}
		return pointer.To(true), nil
	})
}

func expandedPolicyRulesComplete(policy *stable.UnifiedRoleManagementPolicy) bool {
	if policy == nil || policy.Rules == nil || len(*policy.Rules) == 0 {
		return false
	}
	for _, rule := range *policy.Rules {
		switch r := rule.(type) {
		case stable.RawUnifiedRoleManagementPolicyRuleImpl:
			return false
		case stable.UnifiedRoleManagementPolicyEnablementRule:
			if r.EnabledRules == nil {
				return false
			}
		case stable.UnifiedRoleManagementPolicyApprovalRule:
			if r.Setting == nil || !r.Setting.IsApprovalRequired.IsSet() {
				return false
			}
		case stable.UnifiedRoleManagementPolicyExpirationRule:
			if !r.IsExpirationRequired.IsSet() {
				return false
			}
		}
	}
	return true
}

func iso8601DurationsEqual(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if strings.EqualFold(a, b) {
		return true
	}
	da, okA := parseFixedISO8601Duration(a)
	db, okB := parseFixedISO8601Duration(b)
	if okA && okB {
		return da == db
	}
	return false
}

// parseFixedISO8601Duration parses ISO-8601 durations expressible as an exact
// time.Duration (P[n]W[n]DT[n]H[n]M[n]S, e.g. P1D == PT24H).
func parseFixedISO8601Duration(raw string) (time.Duration, bool) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if !strings.HasPrefix(s, "P") || len(s) < 2 {
		return 0, false
	}
	s = s[1:]
	var total time.Duration
	inTime := false
	i := 0
	for i < len(s) {
		if s[i] == 'T' {
			if inTime {
				return 0, false
			}
			inTime = true
			i++
			continue
		}
		start := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == start || i >= len(s) {
			return 0, false
		}
		n, err := strconv.ParseInt(s[start:i], 10, 64)
		if err != nil {
			return 0, false
		}
		unit := s[i]
		i++
		if !inTime {
			switch unit {
			case 'W':
				total += time.Duration(n) * 7 * 24 * time.Hour
			case 'D':
				total += time.Duration(n) * 24 * time.Hour
			default:
				return 0, false
			}
		} else {
			switch unit {
			case 'H':
				total += time.Duration(n) * time.Hour
			case 'M':
				total += time.Duration(n) * time.Minute
			case 'S':
				total += time.Duration(n) * time.Second
			default:
				return 0, false
			}
		}
	}
	return total, true
}
