// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package groups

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

	"github.com/hashicorp/go-azure-sdk/sdk/environments"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-provider-azuread/internal/clients"
	"github.com/hashicorp/terraform-provider-azuread/internal/common"
	groupsclient "github.com/hashicorp/terraform-provider-azuread/internal/services/groups/client"
	"github.com/hashicorp/terraform-provider-azuread/internal/services/groups/parse"
)

func buildMockGroupsClient(t *testing.T, srv *httptest.Server) *clients.Client {
	t.Helper()
	tr := common.NewThrottlingTransport(srv.Client().Transport, common.ThrottlingTransportOptions{
		MaxConcurrency: 10,
		MinConcurrency: 1,
		MaxJitter:      0,
	})
	opts := &common.ClientOptions{
		Environment: environments.Environment{
			MicrosoftGraph: environments.NewApiEndpoint("MicrosoftGraph", srv.URL, nil),
		},
		TenantID:  "00000000-0000-0000-0000-000000000001",
		Transport: tr,
	}
	gc, err := groupsclient.NewClient(opts)
	if err != nil {
		t.Fatalf("building groups client: %v", err)
	}
	return &clients.Client{
		TenantID: opts.TenantID,
		Groups:   gc,
	}
}

func TestGroupResource_ParallelSelectTopRead(t *testing.T) {
	groupID := "11111111-1111-1111-1111-111111111111"
	ownerID := "22222222-2222-2222-2222-222222222222"
	memberID := "33333333-3333-3333-3333-333333333333"
	auID := "44444444-4444-4444-4444-444444444444"
	parentGroupID := "55555555-5555-5555-5555-555555555555"

	var ownersCalls, membersCalls, memberOfCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":              groupID,
				"displayName":     "PIM Security Group",
				"mailEnabled":     false,
				"mailNickname":    "pimsec",
				"securityEnabled": true,
				"groupTypes":      []string{},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID+"/owners":
			ownersCalls.Add(1)
			if got := r.URL.Query().Get("$select"); got != "id" {
				t.Errorf("owners expected $select=id, got %q", got)
			}
			if got := r.URL.Query().Get("$top"); got != "999" {
				t.Errorf("owners expected $top=999, got %q", got)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{"@odata.type": "#microsoft.graph.user", "id": ownerID},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID+"/members":
			membersCalls.Add(1)
			if got := r.URL.Query().Get("$select"); got != "id" {
				t.Errorf("members expected $select=id, got %q", got)
			}
			if got := r.URL.Query().Get("$top"); got != "999" {
				t.Errorf("members expected $top=999, got %q", got)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{"@odata.type": "#microsoft.graph.user", "id": memberID},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID+"/memberOf":
			memberOfCalls.Add(1)
			if got := r.URL.Query().Get("$select"); got != "id" {
				t.Errorf("memberOf expected $select=id, got %q", got)
			}
			if got := r.URL.Query().Get("$top"); got != "999" {
				t.Errorf("memberOf expected $top=999, got %q", got)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{"@odata.type": "#microsoft.graph.administrativeUnit", "id": auID},
					{"@odata.type": "#microsoft.graph.group", "id": parentGroupID},
				},
			})

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := groupResource()
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"display_name":     "PIM Security Group",
		"security_enabled": true,
	})
	d.SetId("/groups/" + groupID)

	meta := buildMockGroupsClient(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("group Read failed: %v", diags)
	}

	if ownersCalls.Load() != 1 || membersCalls.Load() != 1 || memberOfCalls.Load() != 1 {
		t.Fatalf("expected 1 call each for owners/members/memberOf, got %d/%d/%d", ownersCalls.Load(), membersCalls.Load(), memberOfCalls.Load())
	}
	if owners := d.Get("owners").(*schema.Set).List(); len(owners) != 1 || owners[0] != ownerID {
		t.Fatalf("unexpected owners: %v", owners)
	}
	if members := d.Get("members").(*schema.Set).List(); len(members) != 1 || members[0] != memberID {
		t.Fatalf("unexpected members: %v", members)
	}
	if aus := d.Get("administrative_unit_ids").(*schema.Set).List(); len(aus) != 1 || aus[0] != auID {
		t.Fatalf("expected only administrative unit %q, got %v", auID, aus)
	}
}

func TestGroupWithoutMembersResource_ParallelSelectTopRead(t *testing.T) {
	groupID := "11111111-1111-1111-1111-111111111112"
	ownerID := "22222222-2222-2222-2222-222222222222"
	auID := "44444444-4444-4444-4444-444444444444"

	var ownersCalls, memberOfCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":              groupID,
				"displayName":     "PIM Group Without Members",
				"mailEnabled":     false,
				"mailNickname":    "pimwm",
				"securityEnabled": true,
				"groupTypes":      []string{},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID+"/owners":
			ownersCalls.Add(1)
			if got := r.URL.Query().Get("$select"); got != "id" {
				t.Errorf("owners expected $select=id, got %q", got)
			}
			if got := r.URL.Query().Get("$top"); got != "999" {
				t.Errorf("owners expected $top=999, got %q", got)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{"@odata.type": "#microsoft.graph.user", "id": ownerID},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID+"/memberOf":
			memberOfCalls.Add(1)
			if got := r.URL.Query().Get("$select"); got != "id" {
				t.Errorf("memberOf expected $select=id, got %q", got)
			}
			if got := r.URL.Query().Get("$top"); got != "999" {
				t.Errorf("memberOf expected $top=999, got %q", got)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{"@odata.type": "#microsoft.graph.administrativeUnit", "id": auID},
				},
			})

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := groupWithoutMembersResource()
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"display_name":     "PIM Group Without Members",
		"security_enabled": true,
	})
	d.SetId("/groups/" + groupID)

	meta := buildMockGroupsClient(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("group_without_members Read failed: %v", diags)
	}

	if ownersCalls.Load() != 1 || memberOfCalls.Load() != 1 {
		t.Fatalf("expected 1 call each for owners/memberOf, got %d/%d", ownersCalls.Load(), memberOfCalls.Load())
	}
	if aus := d.Get("administrative_unit_ids").(*schema.Set).List(); len(aus) != 1 || aus[0] != auID {
		t.Fatalf("unexpected administrative_unit_ids: %v", aus)
	}
}

func TestGroupMemberResource_CoalescedCacheAndAbsenceConfirmation(t *testing.T) {
	groupID := "aaaaaaaa-0000-4000-8000-000000000001"
	const numMembers = 10
	memberIDs := make([]string, numMembers)
	var mu sync.Mutex
	activeMembers := make(map[string]bool, numMembers)
	for i := 0; i < numMembers; i++ {
		mid := fmt.Sprintf("bbbbbbbb-0000-4000-8000-%012d", i+1)
		memberIDs[i] = mid
		activeMembers[mid] = true
	}
	missingMemberID := "cccccccc-0000-4000-8000-000000000099"

	var listCalls, filteredCalls, deleteCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID+"/members":
			if got := r.URL.Query().Get("$select"); got != "id" {
				t.Errorf("members expected $select=id, got %q", got)
			}
			filter := r.URL.Query().Get("$filter")
			if filter == "" {
				listCalls.Add(1)
				if got := r.URL.Query().Get("$top"); got != "999" {
					t.Errorf("unfiltered members list expected $top=999, got %q", got)
				}
				mu.Lock()
				vals := make([]map[string]interface{}, 0, len(activeMembers))
				for mid := range activeMembers {
					vals = append(vals, map[string]interface{}{"@odata.type": "#microsoft.graph.user", "id": mid})
				}
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": vals})
				return
			}

			filteredCalls.Add(1)
			const prefix = "id eq '"
			mid := strings.TrimSuffix(strings.TrimPrefix(filter, prefix), "'")
			mu.Lock()
			present := activeMembers[mid]
			mu.Unlock()
			vals := []map[string]interface{}{}
			if present {
				vals = append(vals, map[string]interface{}{"@odata.type": "#microsoft.graph.user", "id": mid})
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": vals})

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/beta/groups/"+groupID+"/members/") && strings.HasSuffix(r.URL.Path, "/$ref"):
			deleteCalls.Add(1)
			mid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/beta/groups/"+groupID+"/members/"), "/$ref")
			mu.Lock()
			delete(activeMembers, mid)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := groupMemberResource()
	meta := buildMockGroupsClient(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Concurrent reads of 10 members on the same group must coalesce into 1 list call.
	var wg sync.WaitGroup
	for _, mid := range memberIDs {
		wg.Add(1)
		go func(memberID string) {
			defer wg.Done()
			d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
				"group_object_id":  groupID,
				"member_object_id": memberID,
			})
			d.SetId(parse.NewGroupMemberID(groupID, memberID).String())
			if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
				t.Errorf("Read(%s) failed: %v", memberID, diags)
			}
			if d.Id() == "" {
				t.Errorf("member %s unexpectedly removed from state", memberID)
			}
		}(mid)
	}
	wg.Wait()

	if got := listCalls.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced list call for 10 members, got %d", got)
	}
	if got := filteredCalls.Load(); got != 0 {
		t.Fatalf("expected 0 filtered calls on cache hits, got %d", got)
	}

	// 2. Missing member must confirm absence directly via filtered lookup before clearing state ID.
	dMissing := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_object_id":  groupID,
		"member_object_id": missingMemberID,
	})
	dMissing.SetId(parse.NewGroupMemberID(groupID, missingMemberID).String())
	if diags := res.ReadContext(ctx, dMissing, meta); diags.HasError() {
		t.Fatalf("Read(missing) failed: %v", diags)
	}
	if dMissing.Id() != "" {
		t.Fatalf("expected missing member to be cleared from state, got %q", dMissing.Id())
	}
	if got := filteredCalls.Load(); got != 1 {
		t.Fatalf("expected 1 direct confirmation lookup for missing member, got %d", got)
	}

	// 3. Delete invalidates cache and completes via WaitUntil without a 20s WaitForDeletion penalty.
	dDel := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_object_id":  groupID,
		"member_object_id": memberIDs[0],
	})
	dDel.SetId(parse.NewGroupMemberID(groupID, memberIDs[0]).String())
	start := time.Now()
	if diags := res.DeleteContext(ctx, dDel, meta); diags.HasError() {
		t.Fatalf("Delete failed: %v", diags)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Delete took %v, expected immediate WaitUntil completion", elapsed)
	}
	if deleteCalls.Load() != 1 {
		t.Fatalf("expected 1 DELETE call, got %d", deleteCalls.Load())
	}

	// Next Read after delete must miss invalidated cache and fetch fresh list.
	dAfter := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_object_id":  groupID,
		"member_object_id": memberIDs[1],
	})
	dAfter.SetId(parse.NewGroupMemberID(groupID, memberIDs[1]).String())
	if diags := res.ReadContext(ctx, dAfter, meta); diags.HasError() {
		t.Fatalf("Read after delete failed: %v", diags)
	}
	if got := listCalls.Load(); got != 2 {
		t.Fatalf("expected 2 list calls after delete invalidated cache, got %d", got)
	}
}

// Regression test for Opus M6: when memberOf under $select=id omits @odata.type
// (decoding as RawDirectoryObjectImpl), groupListAdministrativeUnitIDs falls back
// automatically to unprojected memberOf so administrative_unit_ids are never lost.
func TestGroupResource_UntypedMemberOfFallbackPreservesAdministrativeUnits(t *testing.T) {
	groupID := "11111111-1111-1111-1111-111111111199"
	auID := "44444444-4444-4444-4444-444444444499"

	var projectedCalls, fallbackCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":              groupID,
				"displayName":     "AU Group",
				"mailEnabled":     false,
				"mailNickname":    "augrp",
				"securityEnabled": true,
				"groupTypes":      []string{},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID+"/owners":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": []interface{}{}})
		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID+"/members":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": []interface{}{}})
		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID+"/memberOf":
			if r.URL.Query().Get("$select") != "" {
				projectedCalls.Add(1)
				// Simulate missing @odata.type under $select=id.
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value": []map[string]interface{}{{"id": auID}},
				})
				return
			}
			fallbackCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{"@odata.type": "#microsoft.graph.administrativeUnit", "id": auID},
				},
			})
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := groupResource()
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"display_name":     "AU Group",
		"security_enabled": true,
	})
	d.SetId("/groups/" + groupID)

	meta := buildMockGroupsClient(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("Read failed: %v", diags)
	}
	if projectedCalls.Load() != 1 || fallbackCalls.Load() != 1 {
		t.Fatalf("expected 1 projected call + 1 fallback call, got %d/%d", projectedCalls.Load(), fallbackCalls.Load())
	}
	if aus := d.Get("administrative_unit_ids").(*schema.Set).List(); len(aus) != 1 || aus[0] != auID {
		t.Fatalf("expected administrative_unit_ids [%s], got %v", auID, aus)
	}
}

func TestGroupMemberResource_CreateConsecutiveConfirmAndDuplicateGuard(t *testing.T) {
	groupID := "11111111-1111-1111-1111-111111111155"
	memberID := "22222222-2222-2222-2222-222222222255"
	existingMemberID := "33333333-3333-3333-3333-333333333355"

	var addCalls, memberPollCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":              groupID,
				"displayName":     "Member Test Group",
				"securityEnabled": true,
			})

		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID+"/members":
			filter := r.URL.Query().Get("$filter")
			if strings.Contains(filter, memberID) {
				// Simulate replication lag: poll 1 misses, polls 2 & 3 observe the member.
				if memberPollCalls.Add(1) == 1 {
					_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": []interface{}{}})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value": []map[string]interface{}{
						{"@odata.type": "#microsoft.graph.user", "id": memberID},
					},
				})
				return
			}
			// Listing existing members during Create pre-check.
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{"@odata.type": "#microsoft.graph.user", "id": existingMemberID},
				},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/beta/groups/"+groupID+"/members/$ref":
			addCalls.Add(1)
			w.WriteHeader(http.StatusNoContent)

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	meta := buildMockGroupsClient(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Seed the group member cache with a stale entry to confirm Create invalidates it.
	_, _, _ = meta.Groups.GroupMemberIDCache.Get(ctx, groupID, "stale", func(context.Context) (map[string]struct{}, error) {
		return map[string]struct{}{"stale": {}}, nil
	})

	res := groupMemberResource()
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_object_id":  groupID,
		"member_object_id": memberID,
	})
	if diags := res.CreateContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("groupMember Create failed: %v", diags)
	}

	wantID := parse.NewGroupMemberID(groupID, memberID).String()
	if d.Id() != wantID {
		t.Fatalf("expected ID %q, got %q", wantID, d.Id())
	}
	if addCalls.Load() != 1 {
		t.Fatalf("expected 1 POST /members/$ref, got %d", addCalls.Load())
	}
	// Poll 1 missed, polls 2 & 3 confirmed consecutively => 3 total confirmation polls.
	if memberPollCalls.Load() != 3 {
		t.Fatalf("expected 3 visibility polls (1 miss + 2 consecutive hits), got %d", memberPollCalls.Load())
	}
	if meta.Groups.GroupMemberIDCache.EntryCount() != 0 {
		t.Fatalf("expected Create to invalidate GroupMemberIDCache, got %d entries", meta.Groups.GroupMemberIDCache.EntryCount())
	}

	// Duplicate Create for an already-existing member must fail with import-as-exists without POSTing.
	dDup := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_object_id":  groupID,
		"member_object_id": existingMemberID,
	})
	if diags := res.CreateContext(ctx, dDup, meta); !diags.HasError() {
		t.Fatalf("expected duplicate groupMember Create to return an error")
	}
	if addCalls.Load() != 1 {
		t.Fatalf("duplicate Create must not call POST /members/$ref; got %d calls", addCalls.Load())
	}
}

func TestGroupDataSource_ParallelSelectTopRead(t *testing.T) {
	groupID := "11111111-1111-1111-1111-111111111166"
	ownerID := "22222222-2222-2222-2222-222222222266"
	memberID := "33333333-3333-3333-3333-333333333366"
	transitiveMemberID := "44444444-4444-4444-4444-444444444466"

	var ownersCalls, membersCalls, transitiveCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":              groupID,
				"displayName":     "Data Source Group",
				"mailEnabled":     false,
				"mailNickname":    "dsgroup",
				"securityEnabled": true,
				"groupTypes":      []string{},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID+"/owners":
			ownersCalls.Add(1)
			if r.URL.Query().Get("$select") != "id" || r.URL.Query().Get("$top") != "999" {
				t.Errorf("owners expected $select=id&$top=999, got %q", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{{"@odata.type": "#microsoft.graph.user", "id": ownerID}},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID+"/members":
			membersCalls.Add(1)
			if r.URL.Query().Get("$select") != "id" || r.URL.Query().Get("$top") != "999" {
				t.Errorf("members expected $select=id&$top=999, got %q", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{{"@odata.type": "#microsoft.graph.user", "id": memberID}},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/beta/groups/"+groupID+"/transitiveMembers":
			transitiveCalls.Add(1)
			if r.URL.Query().Get("$select") != "id" || r.URL.Query().Get("$top") != "999" {
				t.Errorf("transitiveMembers expected $select=id&$top=999, got %q", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{"@odata.type": "#microsoft.graph.user", "id": memberID},
					{"@odata.type": "#microsoft.graph.user", "id": transitiveMemberID},
				},
			})

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ds := groupDataSource()
	meta := buildMockGroupsClient(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Direct members mode.
	d1 := schema.TestResourceDataRaw(t, ds.Schema, map[string]interface{}{
		"object_id": groupID,
	})
	if diags := ds.ReadContext(ctx, d1, meta); diags.HasError() {
		t.Fatalf("groupDataSource Read (direct) failed: %v", diags)
	}
	if ownersCalls.Load() != 1 || membersCalls.Load() != 1 || transitiveCalls.Load() != 0 {
		t.Fatalf("expected 1 owners / 1 members / 0 transitive calls, got %d/%d/%d", ownersCalls.Load(), membersCalls.Load(), transitiveCalls.Load())
	}
	if got := d1.Get("members").([]interface{}); len(got) != 1 || got[0] != memberID {
		t.Fatalf("unexpected direct members: %v", got)
	}

	// 2. Transitive members mode.
	d2 := schema.TestResourceDataRaw(t, ds.Schema, map[string]interface{}{
		"object_id":                  groupID,
		"include_transitive_members": true,
	})
	if diags := ds.ReadContext(ctx, d2, meta); diags.HasError() {
		t.Fatalf("groupDataSource Read (transitive) failed: %v", diags)
	}
	if ownersCalls.Load() != 2 || membersCalls.Load() != 1 || transitiveCalls.Load() != 1 {
		t.Fatalf("expected 2 owners / 1 members / 1 transitive calls, got %d/%d/%d", ownersCalls.Load(), membersCalls.Load(), transitiveCalls.Load())
	}
	if got := d2.Get("members").([]interface{}); len(got) != 2 {
		t.Fatalf("expected 2 transitive members, got %v", got)
	}
}
