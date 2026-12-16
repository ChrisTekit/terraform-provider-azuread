// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package policies

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-azure-helpers/lang/pointer"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/stable"
	"github.com/hashicorp/go-azure-sdk/sdk/environments"
	"github.com/hashicorp/go-azure-sdk/sdk/nullable"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"github.com/hashicorp/terraform-provider-azuread/internal/clients"
	"github.com/hashicorp/terraform-provider-azuread/internal/common"
	"github.com/hashicorp/terraform-provider-azuread/internal/sdk"
	policiesclient "github.com/hashicorp/terraform-provider-azuread/internal/services/policies/client"
)

func buildMockPoliciesClient(t *testing.T, srv *httptest.Server, tr http.RoundTripper) *clients.Client {
	t.Helper()
	if tr == nil {
		tr = common.NewThrottlingTransport(srv.Client().Transport, common.ThrottlingTransportOptions{
			MaxConcurrency: 10,
			MinConcurrency: 1,
			MaxJitter:      0,
		})
	}
	opts := &common.ClientOptions{
		Environment: environments.Environment{
			MicrosoftGraph: environments.NewApiEndpoint("MicrosoftGraph", srv.URL, nil),
		},
		TenantID:  "00000000-0000-0000-0000-000000000001",
		Transport: tr,
	}
	pc, err := policiesclient.NewClient(opts)
	if err != nil {
		t.Fatalf("building policies client: %v", err)
	}
	return &clients.Client{
		TenantID: opts.TenantID,
		Policies: pc,
	}
}

func makeMockPolicyRulesJSON(requireApproval bool, maxDuration string, approverUserID string, approverGroupID string) []map[string]interface{} {
	return []map[string]interface{}{
		{
			"@odata.type": "#microsoft.graph.unifiedRoleManagementPolicyApprovalRule",
			"id":          "Approval_EndUser_Assignment",
			"target":      map[string]interface{}{"caller": "EndUser", "operations": []string{"All"}, "level": "Assignment"},
			"setting": map[string]interface{}{
				"isApprovalRequired": requireApproval,
				"approvalStages": []map[string]interface{}{
					{
						"primaryApprovers": []map[string]interface{}{
							{"@odata.type": "#microsoft.graph.singleUser", "userId": approverUserID},
							{"@odata.type": "#microsoft.graph.groupMembers", "groupId": approverGroupID},
						},
					},
				},
			},
		},
		{
			"@odata.type": "#microsoft.graph.unifiedRoleManagementPolicyAuthenticationContextRule",
			"id":          "AuthenticationContext_EndUser_Assignment",
			"isEnabled":   true,
			"claimValue":  "c1",
		},
		{
			"@odata.type":  "#microsoft.graph.unifiedRoleManagementPolicyEnablementRule",
			"id":           "Enablement_Admin_Assignment",
			"enabledRules": []string{"Justification"},
		},
		{
			"@odata.type":  "#microsoft.graph.unifiedRoleManagementPolicyEnablementRule",
			"id":           "Enablement_EndUser_Assignment",
			"enabledRules": []string{"MultiFactorAuthentication", "Justification", "Ticketing"},
		},
		{
			"@odata.type":          "#microsoft.graph.unifiedRoleManagementPolicyExpirationRule",
			"id":                   "Expiration_Admin_Eligibility",
			"isExpirationRequired": true,
			"maximumDuration":      "P365D",
		},
		{
			"@odata.type":          "#microsoft.graph.unifiedRoleManagementPolicyExpirationRule",
			"id":                   "Expiration_Admin_Assignment",
			"isExpirationRequired": false,
			"maximumDuration":      "P180D",
		},
		{
			"@odata.type":          "#microsoft.graph.unifiedRoleManagementPolicyExpirationRule",
			"id":                   "Expiration_EndUser_Assignment",
			"isExpirationRequired": true,
			"maximumDuration":      maxDuration,
		},
		{
			"@odata.type":                "#microsoft.graph.unifiedRoleManagementPolicyNotificationRule",
			"id":                         "Notification_Admin_Admin_Assignment",
			"isDefaultRecipientsEnabled": true,
			"notificationLevel":          "All",
			"notificationRecipients":     []string{"sec@example.com"},
		},
	}
}

func TestGroupRoleManagementPolicy_SingleCallExpandedReadAndSelfHealingID(t *testing.T) {
	groupID := "11111111-1111-1111-1111-111111111111"
	oldPolicyGUID := "22222222-2222-2222-2222-222222222222"
	newPolicyGUID := "33333333-3333-3333-3333-333333333333"
	approverUser := "44444444-4444-4444-4444-444444444444"
	approverGroup := "55555555-5555-5555-5555-555555555555"

	oldFullID := fmt.Sprintf("Group_%s_%s", groupID, oldPolicyGUID)
	newFullID := fmt.Sprintf("Group_%s_%s", groupID, newPolicyGUID)

	var listCalls, getPolicyCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/policies/roleManagementPolicyAssignments":
			listCalls.Add(1)
			if got := r.URL.Query().Get("$expand"); got != "policy($expand=rules)" {
				t.Errorf("expected $expand=policy($expand=rules), got %q", got)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{
						"id":               fmt.Sprintf("Group_%s_%s_member", groupID, newPolicyGUID),
						"policyId":         newFullID,
						"roleDefinitionId": "member",
						"scopeId":          groupID,
						"scopeType":        "Group",
						"policy": map[string]interface{}{
							"id":          newFullID,
							"displayName": "Group",
							"description": "Group Policy",
							"scopeId":     groupID,
							"scopeType":   "Group",
							"rules":       makeMockPolicyRulesJSON(true, "PT8H", approverUser, approverGroup),
						},
					},
				},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1.0/policies/roleManagementPolicies/"):
			getPolicyCalls.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(GroupRoleManagementPolicyResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}

	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_id": groupID,
		"role_id":  "member",
	})
	d.SetId(oldFullID)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	meta := buildMockPoliciesClient(t, srv, nil)
	diags := res.ReadContext(ctx, d, meta)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	if listCalls.Load() != 2 || getPolicyCalls.Load() != 0 {
		t.Fatalf("expected 2 assignment list calls (cached read + uncached ID-change confirmation) and 0 policy GET calls; got list=%d get=%d", listCalls.Load(), getPolicyCalls.Load())
	}
	if d.Id() != newFullID {
		t.Fatalf("expected self-healed policy ID %q, got %q", newFullID, d.Id())
	}

	// Steady-state read with matching ID uses 1 call and 0 policy GETs.
	listCalls.Store(0)
	meta.Policies.GroupPolicyCache.Invalidate(groupID)
	if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("steady-state Read failed: %v", diags)
	}
	if listCalls.Load() != 1 || getPolicyCalls.Load() != 0 {
		t.Fatalf("expected 1 assignment list call on steady-state matching ID, got list=%d get=%d", listCalls.Load(), getPolicyCalls.Load())
	}
	if got := d.Get("activation_rules.0.require_approval").(bool); !got {
		t.Fatalf("expected require_approval=true")
	}
	if got := d.Get("activation_rules.0.maximum_duration").(string); got != "PT8H" {
		t.Fatalf("expected maximum_duration=PT8H, got %q", got)
	}
	if got := d.Get("activation_rules.0.required_conditional_access_authentication_context").(string); got != "c1" {
		t.Fatalf("expected auth context c1, got %q", got)
	}
}

func TestGroupRoleManagementPolicy_ImportMatchesExactPolicyIDWithoutRole(t *testing.T) {
	groupID := "11111111-1111-1111-1111-111111111111"
	memberPolicyGUID := "22222222-2222-2222-2222-222222222222"
	ownerPolicyGUID := "33333333-3333-3333-3333-333333333333"
	ownerFullID := fmt.Sprintf("Group_%s_%s", groupID, ownerPolicyGUID)

	var listCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		listCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"value": []map[string]interface{}{
				{
					"id":               fmt.Sprintf("Group_%s_%s_member", groupID, memberPolicyGUID),
					"policyId":         fmt.Sprintf("Group_%s_%s", groupID, memberPolicyGUID),
					"roleDefinitionId": "member",
					"scopeId":          groupID,
					"scopeType":        "Group",
					"policy": map[string]interface{}{
						"id":        fmt.Sprintf("Group_%s_%s", groupID, memberPolicyGUID),
						"scopeId":   groupID,
						"scopeType": "Group",
						"rules":     makeMockPolicyRulesJSON(false, "PT4H", "44444444-4444-4444-4444-444444444444", "55555555-5555-5555-5555-555555555555"),
					},
				},
				{
					"id":               fmt.Sprintf("Group_%s_%s_owner", groupID, ownerPolicyGUID),
					"policyId":         ownerFullID,
					"roleDefinitionId": "owner",
					"scopeId":          groupID,
					"scopeType":        "Group",
					"policy": map[string]interface{}{
						"id":        ownerFullID,
						"scopeId":   groupID,
						"scopeType": "Group",
						"rules":     makeMockPolicyRulesJSON(true, "PT2H", "44444444-4444-4444-4444-444444444444", "55555555-5555-5555-5555-555555555555"),
					},
				},
			},
		})
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(GroupRoleManagementPolicyResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}

	// Simulate import: role_id is empty, only ID is set.
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{})
	d.SetId(ownerFullID)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	diags := res.ReadContext(ctx, d, buildMockPoliciesClient(t, srv, nil))
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	if listCalls.Load() != 1 {
		t.Fatalf("expected 1 expanded list call on import, got %d", listCalls.Load())
	}
	if got := d.Get("role_id").(string); got != "owner" {
		t.Fatalf("expected imported role_id=owner, got %q", got)
	}
	if got := d.Get("activation_rules.0.maximum_duration").(string); got != "PT2H" {
		t.Fatalf("expected owner policy maximum_duration=PT2H, got %q", got)
	}
}

func TestGroupRoleManagementPolicy_CreateUsesThreeCallsAndVerifiesDelayedConsistency(t *testing.T) {
	groupID := "11111111-1111-1111-1111-111111111111"
	defaultPolicyGUID := "22222222-2222-2222-2222-222222222222"
	customPolicyGUID := "33333333-3333-3333-3333-333333333333"
	approverUser := "44444444-4444-4444-4444-444444444444"
	approverGroup := "55555555-5555-5555-5555-555555555555"

	var mu sync.Mutex
	patched := false
	verifyReadsAfterPatch := 0
	var totalCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/policies/roleManagementPolicyAssignments":
			mu.Lock()
			isPatched := patched
			if isPatched {
				verifyReadsAfterPatch++
			}
			// Simulate 1 stale read after PATCH before new policy ID & rules become visible.
			showUpdated := isPatched && verifyReadsAfterPatch >= 2
			mu.Unlock()

			guid := defaultPolicyGUID
			maxDur := "PT8H"
			if showUpdated {
				guid = customPolicyGUID
				maxDur = "PT4H"
			}
			fullID := fmt.Sprintf("Group_%s_%s", groupID, guid)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{
						"id":               fmt.Sprintf("Group_%s_%s_member", groupID, guid),
						"policyId":         fullID,
						"roleDefinitionId": "member",
						"scopeId":          groupID,
						"scopeType":        "Group",
						"policy": map[string]interface{}{
							"id":          fullID,
							"displayName": "Group",
							"description": "Group Policy",
							"scopeId":     groupID,
							"scopeType":   "Group",
							"rules":       makeMockPolicyRulesJSON(false, maxDur, approverUser, approverGroup),
						},
					},
				},
			})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/v1.0/policies/roleManagementPolicies/"):
			mu.Lock()
			patched = true
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(GroupRoleManagementPolicyResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}

	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_id": groupID,
		"role_id":  "member",
		"activation_rules": []interface{}{
			map[string]interface{}{
				"maximum_duration": "PT4H",
			},
		},
	})

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	diags := res.CreateContext(ctx, d, buildMockPoliciesClient(t, srv, nil))
	elapsed := time.Since(start)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}

	// 1 initial expanded lookup + 1 PATCH + 2 verify lookups (1 stale + 1 updated) + 0 post-Create Read calls = 4 calls total.
	if totalCalls.Load() != 4 {
		t.Fatalf("expected 4 total calls (with 1 delayed consistency retry and 0 extra Read calls), got %d", totalCalls.Load())
	}
	if elapsed > 5*time.Second {
		t.Fatalf("expected fast backoff (~500ms), took %v", elapsed)
	}
	wantID := fmt.Sprintf("Group_%s_%s", groupID, customPolicyGUID)
	if d.Id() != wantID {
		t.Fatalf("expected updated policy ID %q, got %q", wantID, d.Id())
	}
	if got := d.Get("activation_rules.0.maximum_duration").(string); got != "PT4H" {
		t.Fatalf("expected maximum_duration=PT4H, got %q", got)
	}
}

// Regression test for H2 + H3 + M4:
// - Explicit `false` booleans (`expiration_required = false`, `require_justification = false`)
//   and `require_ticket_info = true` on Create MUST send a PATCH when Graph defaults differ.
// - Empty `approvalStages: []` MUST NOT panic.
// - Empty `rules: []` in expanded assignment MUST trigger fallback to GetRoleManagementPolicy.
func TestGroupRoleManagementPolicy_ExplicitFalseBooleansEmptyApprovalStagesAndFallback(t *testing.T) {
	groupID := "11111111-1111-1111-1111-111111111111"
	policyGUID := "22222222-2222-2222-2222-222222222222"
	fullID := fmt.Sprintf("Group_%s_%s", groupID, policyGUID)

	var mu sync.Mutex
	expRequired := true
	enabledAdmin := []string{"Justification"}
	var patchCalls, fallbackPolicyGetCalls atomic.Int32

	buildRules := func() []map[string]interface{} {
		mu.Lock()
		defer mu.Unlock()
		return []map[string]interface{}{
			{
				"@odata.type": "#microsoft.graph.unifiedRoleManagementPolicyApprovalRule",
				"id":          "Approval_EndUser_Assignment",
				"setting": map[string]interface{}{
					"isApprovalRequired": false,
					"approvalStages":     []map[string]interface{}{}, // H3: empty slice when approval disabled
				},
			},
			{
				"@odata.type":  "#microsoft.graph.unifiedRoleManagementPolicyEnablementRule",
				"id":           "Enablement_Admin_Assignment",
				"enabledRules": append([]string(nil), enabledAdmin...),
			},
			{
				"@odata.type":          "#microsoft.graph.unifiedRoleManagementPolicyExpirationRule",
				"id":                   "Expiration_Admin_Assignment",
				"isExpirationRequired": expRequired,
				"maximumDuration":      "P180D",
			},
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/policies/roleManagementPolicyAssignments":
			// First call simulates incomplete expansion (rules: []) to verify M4 fallback.
			rules := buildRules()
			if fallbackPolicyGetCalls.Load() == 0 {
				rules = []map[string]interface{}{}
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{
						"id":               fmt.Sprintf("Group_%s_%s_member", groupID, policyGUID),
						"policyId":         fullID,
						"roleDefinitionId": "member",
						"scopeId":          groupID,
						"scopeType":        "Group",
						"policy": map[string]interface{}{
							"id":        fullID,
							"scopeId":   groupID,
							"scopeType": "Group",
							"rules":     rules,
						},
					},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/policies/roleManagementPolicies/"+fullID:
			fallbackPolicyGetCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":        fullID,
				"scopeId":   groupID,
				"scopeType": "Group",
				"rules":     buildRules(),
			})

		case r.Method == http.MethodPatch && r.URL.Path == "/v1.0/policies/roleManagementPolicies/"+fullID:
			patchCalls.Add(1)
			var payload struct {
				Rules []map[string]interface{} `json:"rules"`
			}
			_ = json.NewDecoder(r.Body).Decode(&payload)
			mu.Lock()
			for _, rule := range payload.Rules {
				switch rule["id"] {
				case "Expiration_Admin_Assignment":
					if v, ok := rule["isExpirationRequired"].(bool); ok {
						expRequired = v
					}
				case "Enablement_Admin_Assignment":
					if raw, ok := rule["enabledRules"].([]interface{}); ok {
						next := make([]string, 0, len(raw))
						for _, s := range raw {
							if str, ok := s.(string); ok {
								next = append(next, str)
							}
						}
						enabledAdmin = next
					}
				}
			}
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(GroupRoleManagementPolicyResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	meta := buildMockPoliciesClient(t, srv, nil)

	cfg := terraform.NewResourceConfigRaw(map[string]interface{}{
		"group_id": groupID,
		"role_id":  "member",
		"active_assignment_rules": []interface{}{
			map[string]interface{}{
				"expiration_required":   false,
				"require_justification": false,
				"require_ticket_info":   true,
			},
		},
	})

	diff, err := res.Diff(ctx, nil, cfg, meta)
	if err != nil {
		t.Fatalf("Diff failed: %v", err)
	}
	state, diags := res.Apply(ctx, nil, diff, meta)
	if diags.HasError() {
		t.Fatalf("Apply failed: %v", diags)
	}

	if fallbackPolicyGetCalls.Load() != 1 {
		t.Fatalf("expected 1 fallback policy GET when expanded rules were empty, got %d", fallbackPolicyGetCalls.Load())
	}
	if patchCalls.Load() != 1 {
		t.Fatalf("expected 1 PATCH for explicit false booleans + require_ticket_info, got %d", patchCalls.Load())
	}
	if got := state.Attributes["active_assignment_rules.0.expiration_required"]; got != "false" {
		t.Fatalf("expected expiration_required=false in state, got %q", got)
	}
	if got := state.Attributes["active_assignment_rules.0.require_justification"]; got != "false" {
		t.Fatalf("expected require_justification=false in state, got %q", got)
	}
	if got := state.Attributes["active_assignment_rules.0.require_ticket_info"]; got != "true" {
		t.Fatalf("expected require_ticket_info=true in state, got %q", got)
	}
}

func TestGroupRoleManagementPolicy_SharedGroupCacheForMemberAndOwner(t *testing.T) {
	groupID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	memberPolicyID := fmt.Sprintf("Group_%s_11111111-1111-1111-1111-111111111111", groupID)
	ownerPolicyID := fmt.Sprintf("Group_%s_22222222-2222-2222-2222-222222222222", groupID)
	approverUser := "44444444-4444-4444-4444-444444444444"
	approverGroup := "55555555-5555-5555-5555-555555555555"

	var listCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/v1.0/policies/roleManagementPolicyAssignments" {
			listCalls.Add(1)
			if got := r.URL.Query().Get("$expand"); got != "policy($expand=rules)" {
				t.Errorf("expected $expand=policy($expand=rules), got %q", got)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{
						"id":               memberPolicyID + "_member",
						"policyId":         memberPolicyID,
						"roleDefinitionId": "member",
						"scopeId":          groupID,
						"scopeType":        "Group",
						"policy": map[string]interface{}{
							"id":          memberPolicyID,
							"displayName": "Member Policy",
							"description": "Group Member Policy",
							"scopeId":     groupID,
							"scopeType":   "Group",
							"rules":       makeMockPolicyRulesJSON(false, "PT4H", approverUser, approverGroup),
						},
					},
					{
						"id":               ownerPolicyID + "_owner",
						"policyId":         ownerPolicyID,
						"roleDefinitionId": "owner",
						"scopeId":          groupID,
						"scopeType":        "Group",
						"policy": map[string]interface{}{
							"id":          ownerPolicyID,
							"displayName": "Owner Policy",
							"description": "Group Owner Policy",
							"scopeId":     groupID,
							"scopeType":   "Group",
							"rules":       makeMockPolicyRulesJSON(true, "PT8H", approverUser, approverGroup),
						},
					},
				},
			})
			return
		}
		t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(GroupRoleManagementPolicyResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}

	meta := buildMockPoliciesClient(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Concurrent reads for both member and owner policies on the same group must coalesce into 1 Graph call.
	var wg sync.WaitGroup
	results := make([]*schema.ResourceData, 2)
	roles := []struct {
		roleID   string
		policyID string
	}{
		{roleID: "member", policyID: memberPolicyID},
		{roleID: "owner", policyID: ownerPolicyID},
	}

	for i, tc := range roles {
		wg.Add(1)
		go func(idx int, roleID, policyID string) {
			defer wg.Done()
			d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
				"group_id": groupID,
				"role_id":  roleID,
			})
			d.SetId(policyID)
			if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
				t.Errorf("Read(%s) failed: %v", roleID, diags)
			}
			results[idx] = d
		}(i, tc.roleID, tc.policyID)
	}
	wg.Wait()

	if got := listCalls.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced Graph call for member+owner policy reads on same group, got %d", got)
	}
	if got := results[0].Get("activation_rules.0.maximum_duration").(string); got != "PT4H" {
		t.Fatalf("member policy maximum_duration = %q, want PT4H", got)
	}
	if got := results[1].Get("activation_rules.0.maximum_duration").(string); got != "PT8H" {
		t.Fatalf("owner policy maximum_duration = %q, want PT8H", got)
	}

	// Invalidation forces a fresh fetch on the next read.
	meta.Policies.GroupPolicyCache.Invalidate(groupID)
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_id": groupID,
		"role_id":  "member",
	})
	d.SetId(memberPolicyID)
	if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("Read after invalidate failed: %v", diags)
	}
	if got := listCalls.Load(); got != 2 {
		t.Fatalf("expected 2 Graph calls after invalidation, got %d", got)
	}
}

// Regression test for Astra H1, M5, L3 and Opus M4:
// - Partial enablement config preserves omitted existing Graph rules (MFA + Justification).
// - Missing @odata.type on expanded rules falls back cleanly without panicking.
// - Disabled auth context clears state and ignores stale claimValue during verification.
func TestGroupRoleManagementPolicy_PartialMergeAndMissingODataTypeFallback(t *testing.T) {
	groupID := "77777777-1111-1111-1111-111111111111"
	policyGUID := "88888888-2222-2222-2222-222222222222"
	fullID := fmt.Sprintf("Group_%s_%s", groupID, policyGUID)

	var fallbackGetCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/policies/roleManagementPolicyAssignments":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{
						"id":               fullID + "_member",
						"policyId":         fullID,
						"roleDefinitionId": "member",
						"scopeId":          groupID,
						"scopeType":        "Group",
						"policy": map[string]interface{}{
							"id":        fullID,
							"scopeId":   groupID,
							"scopeType": "Group",
							"rules": []map[string]interface{}{
								{
									"id":                   "Expiration_Admin_Assignment",
									"isExpirationRequired": true,
									"maximumDuration":      "P180D",
								},
							},
						},
					},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/policies/roleManagementPolicies/"+fullID:
			fallbackGetCalls.Add(1)
			rules := makeMockPolicyRulesJSON(false, "PT8H", "44444444-4444-4444-4444-444444444444", "55555555-5555-5555-5555-555555555555")
			rules[1]["isEnabled"] = false
			rules[1]["claimValue"] = "c1"
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":        fullID,
				"scopeId":   groupID,
				"scopeType": "Group",
				"rules":     rules,
			})

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(GroupRoleManagementPolicyResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}

	meta := buildMockPoliciesClient(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_id": groupID,
		"role_id":  "member",
		"activation_rules": []interface{}{
			map[string]interface{}{
				"required_conditional_access_authentication_context": "c1",
			},
		},
	})
	d.SetId(fullID)
	if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("Read failed on missing @odata.type fallback: %v", diags)
	}
	if fallbackGetCalls.Load() != 1 {
		t.Fatalf("expected 1 fallback direct policy GET when @odata.type was missing, got %d", fallbackGetCalls.Load())
	}
	if got := d.Get("activation_rules.0.required_conditional_access_authentication_context").(string); got != "" {
		t.Fatalf("expected disabled auth context to clear state attribute, got %q", got)
	}

	// Verify mergeEnablementRules directly for partial combinations (Astra H1).
	existing := []string{"MultiFactorAuthentication", "Justification", "CustomFutureRule"}
	merged := mergeEnablementRules(&existing, false, false, false, false, true, true)
	if !stringSlicesEqualUnordered(merged, []string{"MultiFactorAuthentication", "Justification", "Ticketing", "CustomFutureRule"}) {
		t.Fatalf("partial ticket-only merge wiped existing rules: got %v", merged)
	}
	mergedDisableJust := mergeEnablementRules(&existing, false, false, true, false, true, true)
	if !stringSlicesEqualUnordered(mergedDisableJust, []string{"MultiFactorAuthentication", "Ticketing", "CustomFutureRule"}) {
		t.Fatalf("explicit false justification merge wrong: got %v", mergedDisableJust)
	}

	if !iso8601DurationsEqual("P1D", "PT24H") {
		t.Fatalf("expected P1D == PT24H")
	}
	if iso8601DurationsEqual("PT30M", "PT40M") {
		t.Fatalf("expected PT30M != PT40M")
	}

	// Neon H3: verification matching edge cases on real Graph responses.
	// 1. Expiration disabled where Graph omits/clears maximumDuration.
	if !policyRuleMatches(
		stable.UnifiedRoleManagementPolicyExpirationRule{IsExpirationRequired: nullable.Value(false)},
		stable.UnifiedRoleManagementPolicyExpirationRule{IsExpirationRequired: nullable.Value(false), MaximumDuration: nullable.Value("P180D")},
	) {
		t.Fatalf("expected disabled expiration rule to match when Graph clears maximumDuration")
	}
	// 2. Notification recipient email case normalization.
	if !policyRuleMatches(
		stable.UnifiedRoleManagementPolicyNotificationRule{NotificationRecipients: pointer.To([]string{"secops@contoso.com"})},
		stable.UnifiedRoleManagementPolicyNotificationRule{NotificationRecipients: pointer.To([]string{"SecOps@Contoso.com"})},
	) {
		t.Fatalf("expected case-insensitive notification recipient match")
	}
	// 3. Disabling approval with existing non-user/group stages (e.g. RequestorManager) must not time out.
	mgrStages := []stable.UnifiedApprovalStage{{PrimaryApprovers: pointer.To([]stable.SubjectSet{stable.RequestorManager{}})}}
	if !policyRuleMatches(
		stable.UnifiedRoleManagementPolicyApprovalRule{Setting: &stable.ApprovalSettings{IsApprovalRequired: nullable.Value(false), ApprovalStages: &mgrStages}},
		stable.UnifiedRoleManagementPolicyApprovalRule{Setting: &stable.ApprovalSettings{IsApprovalRequired: nullable.Value(false), ApprovalStages: &mgrStages}},
	) {
		t.Fatalf("expected disabled approval rule to skip non-user/group stage comparison")
	}
}

func TestPolicyRuleMatches_ApprovalNotificationAuthContextAndUnknownFailClosed(t *testing.T) {
	userA := "44444444-4444-4444-4444-444444444444"
	groupB := "55555555-5555-5555-5555-555555555555"
	userC := "66666666-6666-6666-6666-666666666666"

	// Approval stages: unordered & case-insensitive UUID match when enabled.
	gotStages := []stable.UnifiedApprovalStage{{
		PrimaryApprovers: pointer.To([]stable.SubjectSet{
			stable.GroupMembers{GroupId: nullable.Value(strings.ToUpper(groupB))},
			stable.SingleUser{UserId: nullable.Value(strings.ToUpper(userA))},
		}),
	}}
	wantStages := []stable.UnifiedApprovalStage{{
		PrimaryApprovers: pointer.To([]stable.SubjectSet{
			stable.SingleUser{UserId: nullable.Value(userA)},
			stable.GroupMembers{GroupId: nullable.Value(groupB)},
		}),
	}}
	mismatchStages := []stable.UnifiedApprovalStage{{
		PrimaryApprovers: pointer.To([]stable.SubjectSet{
			stable.SingleUser{UserId: nullable.Value(userC)},
			stable.GroupMembers{GroupId: nullable.Value(groupB)},
		}),
	}}
	unknownApproverStages := []stable.UnifiedApprovalStage{{
		PrimaryApprovers: pointer.To([]stable.SubjectSet{
			stable.RequestorManager{},
		}),
	}}

	if !policyRuleMatches(
		stable.UnifiedRoleManagementPolicyApprovalRule{Setting: &stable.ApprovalSettings{IsApprovalRequired: nullable.Value(true), ApprovalStages: &gotStages}},
		stable.UnifiedRoleManagementPolicyApprovalRule{Setting: &stable.ApprovalSettings{IsApprovalRequired: nullable.Value(true), ApprovalStages: &wantStages}},
	) {
		t.Fatalf("expected approval stages to match regardless of approver order/case")
	}
	if policyRuleMatches(
		stable.UnifiedRoleManagementPolicyApprovalRule{Setting: &stable.ApprovalSettings{IsApprovalRequired: nullable.Value(true), ApprovalStages: &gotStages}},
		stable.UnifiedRoleManagementPolicyApprovalRule{Setting: &stable.ApprovalSettings{IsApprovalRequired: nullable.Value(true), ApprovalStages: &mismatchStages}},
	) {
		t.Fatalf("expected mismatched approver stage to return false")
	}
	if policyRuleMatches(
		stable.UnifiedRoleManagementPolicyApprovalRule{Setting: &stable.ApprovalSettings{IsApprovalRequired: nullable.Value(true), ApprovalStages: &unknownApproverStages}},
		stable.UnifiedRoleManagementPolicyApprovalRule{Setting: &stable.ApprovalSettings{IsApprovalRequired: nullable.Value(true), ApprovalStages: &unknownApproverStages}},
	) {
		t.Fatalf("expected unknown approver subjectSet to fail closed when approval is required")
	}
	if policyRuleMatches(
		stable.UnifiedRoleManagementPolicyApprovalRule{Setting: nil},
		stable.UnifiedRoleManagementPolicyApprovalRule{Setting: &stable.ApprovalSettings{IsApprovalRequired: nullable.Value(true)}},
	) {
		t.Fatalf("expected nil got.Setting to return false")
	}

	// Notification rules: level, default recipients, notificationType, recipientType, and case-insensitive emails.
	notifGot := stable.UnifiedRoleManagementPolicyNotificationRule{
		IsDefaultRecipientsEnabled: nullable.Value(true),
		NotificationLevel:          nullable.Value("All"),
		NotificationType:           nullable.Value("Email"),
		RecipientType:              nullable.Value("Admin"),
		NotificationRecipients:     pointer.To([]string{"a@example.com", "b@example.com"}),
	}
	notifWantMatch := stable.UnifiedRoleManagementPolicyNotificationRule{
		IsDefaultRecipientsEnabled: nullable.Value(true),
		NotificationLevel:          nullable.Value("All"),
		NotificationType:           nullable.Value("Email"),
		RecipientType:              nullable.Value("Admin"),
		NotificationRecipients:     pointer.To([]string{"B@EXAMPLE.COM", "a@example.com"}),
	}
	notifWantBadLevel := notifWantMatch
	notifWantBadLevel.NotificationLevel = nullable.Value("Critical")
	notifWantBadRecip := notifWantMatch
	notifWantBadRecip.NotificationRecipients = pointer.To([]string{"a@example.com"})

	if !policyRuleMatches(notifGot, notifWantMatch) {
		t.Fatalf("expected notification rule match")
	}
	if policyRuleMatches(notifGot, notifWantBadLevel) {
		t.Fatalf("expected mismatched notification level to fail")
	}
	if policyRuleMatches(notifGot, notifWantBadRecip) {
		t.Fatalf("expected mismatched notification recipients to fail")
	}

	// Auth context: enabled checks claimValue; disabled ignores stale claimValue.
	if !policyRuleMatches(
		stable.UnifiedRoleManagementPolicyAuthenticationContextRule{IsEnabled: nullable.Value(true), ClaimValue: nullable.Value("c1")},
		stable.UnifiedRoleManagementPolicyAuthenticationContextRule{IsEnabled: nullable.Value(true), ClaimValue: nullable.Value("c1")},
	) {
		t.Fatalf("expected matching auth context rule")
	}
	if policyRuleMatches(
		stable.UnifiedRoleManagementPolicyAuthenticationContextRule{IsEnabled: nullable.Value(true), ClaimValue: nullable.Value("c2")},
		stable.UnifiedRoleManagementPolicyAuthenticationContextRule{IsEnabled: nullable.Value(true), ClaimValue: nullable.Value("c1")},
	) {
		t.Fatalf("expected mismatched auth context claimValue to fail")
	}
	if !policyRuleMatches(
		stable.UnifiedRoleManagementPolicyAuthenticationContextRule{IsEnabled: nullable.Value(false), ClaimValue: nullable.Value("stale")},
		stable.UnifiedRoleManagementPolicyAuthenticationContextRule{IsEnabled: nullable.Value(false)},
	) {
		t.Fatalf("expected disabled auth context rule to ignore stale claimValue")
	}

	// Unrecognized / raw base rule MUST fail closed.
	raw := stable.RawUnifiedRoleManagementPolicyRuleImpl{}
	if policyRuleMatches(raw, raw) {
		t.Fatalf("expected unrecognized rule type to fail closed")
	}
}

func TestGroupRoleManagementPolicy_ApprovalAndNotificationCreateAndNoOpSkip(t *testing.T) {
	groupID := "99999999-1111-1111-1111-111111111111"
	policyGUID := "99999999-2222-2222-2222-222222222222"
	fullID := fmt.Sprintf("Group_%s_%s", groupID, policyGUID)
	approverUser := "99999999-3333-3333-3333-333333333333"
	approverGroup := "99999999-4444-4444-4444-444444444444"

	var mu sync.Mutex
	liveRules := makeMockPolicyRulesJSON(false, "PT8H", approverUser, approverGroup)
	// Give the existing notification rule a target so we verify expandNotificationSettings preserves it.
	liveRules[7]["target"] = map[string]interface{}{"caller": "Admin", "operations": []string{"All"}, "level": "Assignment"}

	var patchCalls atomic.Int32
	var sawNotifTargetPreserved atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/policies/roleManagementPolicyAssignments":
			mu.Lock()
			rulesCopy := append([]map[string]interface{}(nil), liveRules...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{
						"id":               fullID + "_member",
						"policyId":         fullID,
						"roleDefinitionId": "member",
						"scopeId":          groupID,
						"scopeType":        "Group",
						"policy": map[string]interface{}{
							"id":        fullID,
							"scopeId":   groupID,
							"scopeType": "Group",
							"rules":     rulesCopy,
						},
					},
				},
			})

		case r.Method == http.MethodPatch && r.URL.Path == "/v1.0/policies/roleManagementPolicies/"+fullID:
			patchCalls.Add(1)
			var payload struct {
				Rules []map[string]interface{} `json:"rules"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decoding PATCH body: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			for _, incoming := range payload.Rules {
				id, _ := incoming["id"].(string)
				if id == "Notification_Admin_Admin_Assignment" {
					if target, ok := incoming["target"].(map[string]interface{}); ok && target["caller"] == "Admin" {
						sawNotifTargetPreserved.Store(true)
					}
				}
				for i, existing := range liveRules {
					if existing["id"] == id {
						liveRules[i] = incoming
						break
					}
				}
			}
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(GroupRoleManagementPolicyResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}
	meta := buildMockPoliciesClient(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := map[string]interface{}{
		"group_id": groupID,
		"role_id":  "member",
		"activation_rules": []interface{}{
			map[string]interface{}{
				"maximum_duration": "PT8H",
				"require_approval": true,
				"approval_stage": []interface{}{
					map[string]interface{}{
						"primary_approver": []interface{}{
							map[string]interface{}{"object_id": approverUser, "type": "singleUser"},
							map[string]interface{}{"object_id": approverGroup, "type": "groupMembers"},
						},
					},
				},
			},
		},
		"notification_rules": []interface{}{
			map[string]interface{}{
				"active_assignments": []interface{}{
					map[string]interface{}{
						"admin_notifications": []interface{}{
							map[string]interface{}{
								"default_recipients":    false,
								"notification_level":    "Critical",
								"additional_recipients": []interface{}{"Ops@Example.com", "sec@example.com"},
							},
						},
					},
				},
			},
		},
	}

	// 1. First Create patches approval + notification rules and verifies them.
	d1 := schema.TestResourceDataRaw(t, res.Schema, cfg)
	if diags := res.CreateContext(ctx, d1, meta); diags.HasError() {
		t.Fatalf("Create failed: %v", diags)
	}
	if patchCalls.Load() != 1 {
		t.Fatalf("expected 1 PATCH on Create, got %d", patchCalls.Load())
	}
	if !sawNotifTargetPreserved.Load() {
		t.Fatalf("expected expandNotificationSettings to preserve existing rule target on PATCH")
	}

	// 2. Re-applying identical config (already live on Graph) must skip PATCH completely.
	d2 := schema.TestResourceDataRaw(t, res.Schema, cfg)
	if diags := res.CreateContext(ctx, d2, meta); diags.HasError() {
		t.Fatalf("No-op Create failed: %v", diags)
	}
	if patchCalls.Load() != 1 {
		t.Fatalf("expected no-op Create to skip PATCH (total still 1), got %d", patchCalls.Load())
	}
}

// Regression tests for Astra final safety audit findings H2 and M2:
// - H2: Expanded enablement rule with omitted/nil enabledRules triggers direct policy GET fallback;
//       if the existing rule is still missing/nil, partial enablement update refuses to PATCH.
// - M2: Updating notification settings while omitting additional_recipients preserves existing recipients.
func TestGroupRoleManagementPolicy_AstraH2AndM2Regressions(t *testing.T) {
	groupID := "aaaaaaaa-1111-1111-1111-111111111111"
	policyGUID := "aaaaaaaa-2222-2222-2222-222222222222"
	fullID := fmt.Sprintf("Group_%s_%s", groupID, policyGUID)
	approverUser := "aaaaaaaa-3333-3333-3333-333333333333"
	approverGroup := "aaaaaaaa-4444-4444-4444-444444444444"

	t.Run("H2: nil enabledRules in expanded response falls back to direct GET and fails closed if still missing", func(t *testing.T) {
		if expandedPolicyRulesComplete(&stable.UnifiedRoleManagementPolicy{
			Rules: pointer.To([]stable.UnifiedRoleManagementPolicyRule{
				stable.UnifiedRoleManagementPolicyEnablementRule{
					Id:           pointer.To("Enablement_Admin_Assignment"),
					EnabledRules: nil, // missing!
				},
			}),
		}) {
			t.Fatalf("expandedPolicyRulesComplete must return false when EnablementRule.EnabledRules is nil")
		}

		// Direct policy missing Enablement_Admin_Assignment entirely -> partial update MUST fail without PATCH.
		var patchCalls atomic.Int32
		var directGetCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/v1.0/policies/roleManagementPolicyAssignments":
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value": []map[string]interface{}{
						{
							"id":               fullID + "_member",
							"policyId":         fullID,
							"roleDefinitionId": "member",
							"scopeId":          groupID,
							"scopeType":        "Group",
							"policy": map[string]interface{}{
								"id":        fullID,
								"scopeId":   groupID,
								"scopeType": "Group",
								"rules": []map[string]interface{}{
									{
										"@odata.type": "#microsoft.graph.unifiedRoleManagementPolicyEnablementRule",
										"id":          "Enablement_Admin_Assignment",
										// enabledRules intentionally omitted!
									},
								},
							},
						},
					},
				})

			case r.Method == http.MethodGet && r.URL.Path == "/v1.0/policies/roleManagementPolicies/"+fullID:
				directGetCalls.Add(1)
				// Direct GET also lacks Enablement_Admin_Assignment.
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":        fullID,
					"scopeId":   groupID,
					"scopeType": "Group",
					"rules": []map[string]interface{}{
						{
							"@odata.type":          "#microsoft.graph.unifiedRoleManagementPolicyExpirationRule",
							"id":                   "Expiration_Admin_Assignment",
							"isExpirationRequired": false,
							"maximumDuration":      "P180D",
						},
					},
				})

			case r.Method == http.MethodPatch:
				patchCalls.Add(1)
				w.WriteHeader(http.StatusNoContent)

			default:
				t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		wrapper := sdk.NewResourceWrapper(GroupRoleManagementPolicyResource{})
		res, err := wrapper.Resource()
		if err != nil {
			t.Fatalf("wrapping resource: %v", err)
		}
		meta := buildMockPoliciesClient(t, srv, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		// Update enabling ONLY require_ticket_info on activation_rules while existing rule is absent -> must fail closed.
		d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
			"group_id": groupID,
			"role_id":  "member",
			"activation_rules": []interface{}{
				map[string]interface{}{
					"require_ticket_info": true,
				},
			},
		})
		d.SetId(fullID)
		if diags := res.UpdateContext(ctx, d, meta); !diags.HasError() {
			t.Fatalf("expected Update to fail closed when existing enablement rule is missing")
		}
		if directGetCalls.Load() == 0 {
			t.Fatalf("expected incomplete expanded response to fall back to direct policy GET")
		}
		if patchCalls.Load() != 0 {
			t.Fatalf("must not PATCH when existing enablement controls cannot be preserved; got %d PATCH calls", patchCalls.Load())
		}
	})

	t.Run("M2: omitting additional_recipients preserves existing Graph notification recipients", func(t *testing.T) {
		var mu sync.Mutex
		liveRules := makeMockPolicyRulesJSON(false, "PT8H", approverUser, approverGroup)
		var capturedRecipients []string
		var patchCalls atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/v1.0/policies/roleManagementPolicyAssignments":
				mu.Lock()
				rulesCopy := append([]map[string]interface{}(nil), liveRules...)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value": []map[string]interface{}{
						{
							"id":               fullID + "_member",
							"policyId":         fullID,
							"roleDefinitionId": "member",
							"scopeId":          groupID,
							"scopeType":        "Group",
							"policy": map[string]interface{}{
								"id":        fullID,
								"scopeId":   groupID,
								"scopeType": "Group",
								"rules":     rulesCopy,
							},
						},
					},
				})

			case r.Method == http.MethodPatch && r.URL.Path == "/v1.0/policies/roleManagementPolicies/"+fullID:
				patchCalls.Add(1)
				var payload struct {
					Rules []map[string]interface{} `json:"rules"`
				}
				_ = json.NewDecoder(r.Body).Decode(&payload)
				mu.Lock()
				for _, incoming := range payload.Rules {
					if incoming["id"] == "Notification_Admin_Admin_Assignment" {
						if recips, ok := incoming["notificationRecipients"].([]interface{}); ok {
							for _, v := range recips {
								if s, ok := v.(string); ok {
									capturedRecipients = append(capturedRecipients, s)
								}
							}
						}
						liveRules[7] = incoming
					}
				}
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)

			default:
				t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		wrapper := sdk.NewResourceWrapper(GroupRoleManagementPolicyResource{})
		res, err := wrapper.Resource()
		if err != nil {
			t.Fatalf("wrapping resource: %v", err)
		}
		meta := buildMockPoliciesClient(t, srv, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		// Configure notification_level and default_recipients while OMITTING additional_recipients.
		d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
			"group_id": groupID,
			"role_id":  "member",
			"notification_rules": []interface{}{
				map[string]interface{}{
					"active_assignments": []interface{}{
						map[string]interface{}{
							"admin_notifications": []interface{}{
								map[string]interface{}{
									"default_recipients": false,
									"notification_level": "Critical",
								},
							},
						},
					},
				},
			},
		})
		if diags := res.CreateContext(ctx, d, meta); diags.HasError() {
			t.Fatalf("Create failed: %v", diags)
		}
		if patchCalls.Load() != 1 {
			t.Fatalf("expected 1 PATCH, got %d", patchCalls.Load())
		}
		if len(capturedRecipients) != 1 || capturedRecipients[0] != "sec@example.com" {
			t.Fatalf("expected existing notificationRecipients [sec@example.com] to be preserved, got %v", capturedRecipients)
		}
	})
}
