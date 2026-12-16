// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package directoryroles

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/stable"
	"github.com/hashicorp/go-azure-sdk/sdk/environments"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-provider-azuread/internal/clients"
	"github.com/hashicorp/terraform-provider-azuread/internal/common"
	drclient "github.com/hashicorp/terraform-provider-azuread/internal/services/directoryroles/client"
)

func buildMockDirectoryRolesClient(t *testing.T, srv *httptest.Server) *clients.Client {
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
	c, err := drclient.NewClient(opts)
	if err != nil {
		t.Fatalf("building directory roles client: %v", err)
	}
	return &clients.Client{
		TenantID:       opts.TenantID,
		DirectoryRoles: c,
	}
}

func TestDirectoryRoleAssignment_CoalescedCacheFastCreateAndFallback(t *testing.T) {
	roleID := "62e90394-69f5-4237-9190-012177145e10"
	idA := "RoleAssign_UpperA"
	idB := "roleassign_uppera"
	idCreated := "RoleAssign_New001"
	idMissing := "RoleAssign_Gone99"

	var mu sync.Mutex
	store := map[string]map[string]interface{}{
		idA: {
			"id":               idA,
			"principalId":      "11111111-1111-1111-1111-111111111101",
			"roleDefinitionId": roleID,
			"directoryScopeId": "/",
		},
		idB: {
			"id":               idB,
			"principalId":      "11111111-1111-1111-1111-111111111102",
			"roleDefinitionId": roleID,
			"directoryScopeId": "/",
		},
	}

	var listCalls, getCalls, postCalls, deleteCalls atomic.Int32
	var createdVisible atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/roleManagement/directory/roleAssignments":
			listCalls.Add(1)
			if got := r.URL.Query().Get("$select"); got != "id,appScopeId,directoryScopeId,principalId,roleDefinitionId" {
				t.Errorf("unexpected $select: %q", got)
			}
			mu.Lock()
			vals := make([]interface{}, 0, len(store))
			for _, v := range store {
				vals = append(vals, v)
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": vals})

		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/roleManagement/directory/roleAssignments":
			postCalls.Add(1)
			mu.Lock()
			store[idCreated] = map[string]interface{}{
				"id":               idCreated,
				"principalId":      "11111111-1111-1111-1111-111111111103",
				"roleDefinitionId": roleID,
				"directoryScopeId": "/",
			}
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(store[idCreated])

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1.0/roleManagement/directory/roleAssignments/"):
			n := getCalls.Add(1)
			aid := strings.TrimPrefix(r.URL.Path, "/v1.0/roleManagement/directory/roleAssignments/")
			// Simulate 1 transient 404 right after Create before becoming visible.
			if aid == idCreated && !createdVisible.Swap(true) {
				_ = n
				w.WriteHeader(http.StatusNotFound)
				return
			}
			mu.Lock()
			item, ok := store[aid]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(item)

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1.0/roleManagement/directory/roleAssignments/"):
			deleteCalls.Add(1)
			aid := strings.TrimPrefix(r.URL.Path, "/v1.0/roleManagement/directory/roleAssignments/")
			mu.Lock()
			delete(store, aid)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := directoryRoleAssignmentResource()
	meta := buildMockDirectoryRolesClient(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Concurrent reads coalesce into 1 list call and preserve case-sensitive IDs.
	var wg sync.WaitGroup
	ids := []string{idA, idB}
	datas := make([]*schema.ResourceData, 2)
	for i, aid := range ids {
		wg.Add(1)
		go func(idx int, assignmentID string) {
			defer wg.Done()
			d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{})
			d.SetId(stable.NewRoleManagementDirectoryRoleAssignmentID(assignmentID).ID())
			if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
				t.Errorf("Read(%s) failed: %v", assignmentID, diags)
			}
			datas[idx] = d
		}(i, aid)
	}
	wg.Wait()

	if listCalls.Load() != 1 {
		t.Fatalf("expected 1 coalesced list call, got %d", listCalls.Load())
	}
	if datas[0].Get("principal_object_id").(string) != "11111111-1111-1111-1111-111111111101" {
		t.Fatalf("idA principal mismatch: %q", datas[0].Get("principal_object_id"))
	}
	if datas[1].Get("principal_object_id").(string) != "11111111-1111-1111-1111-111111111102" {
		t.Fatalf("idB principal mismatch: %q", datas[1].Get("principal_object_id"))
	}

	// 2. Missing item confirms 404 directly before removing from state.
	dGone := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{})
	dGone.SetId(stable.NewRoleManagementDirectoryRoleAssignmentID(idMissing).ID())
	if diags := res.ReadContext(ctx, dGone, meta); diags.HasError() {
		t.Fatalf("Read(missing) failed: %v", diags)
	}
	if dGone.Id() != "" {
		t.Fatalf("expected missing role assignment to be removed from state, got %q", dGone.Id())
	}

	// 3. Create handles delayed visibility via WaitUntil without 3x1s sleep or extra post-create Read.
	dCreate := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"role_id":             roleID,
		"principal_object_id": "11111111-1111-1111-1111-111111111103",
		"directory_scope_id":  "/",
	})
	start := time.Now()
	if diags := res.CreateContext(ctx, dCreate, meta); diags.HasError() {
		t.Fatalf("Create failed: %v", diags)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Create took %v, expected fast WaitUntil completion", elapsed)
	}
	if postCalls.Load() != 1 {
		t.Fatalf("expected 1 POST, got %d", postCalls.Load())
	}
	// getCalls = 1 (missing check) + 3 (1 initial 404 + 2 consecutive verified 200s; NO redundant post-create Read).
	if getCalls.Load() != 4 {
		t.Fatalf("expected 4 total direct GETs, got %d", getCalls.Load())
	}

	// 4. Delete invalidates cache so next Read fetches fresh list.
	if diags := res.DeleteContext(ctx, dCreate, meta); diags.HasError() {
		t.Fatalf("Delete failed: %v", diags)
	}
	if deleteCalls.Load() != 1 {
		t.Fatalf("expected 1 DELETE, got %d", deleteCalls.Load())
	}
	dAfter := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{})
	dAfter.SetId(stable.NewRoleManagementDirectoryRoleAssignmentID(idA).ID())
	if diags := res.ReadContext(ctx, dAfter, meta); diags.HasError() {
		t.Fatalf("Read after delete failed: %v", diags)
	}
	if listCalls.Load() != 2 {
		t.Fatalf("expected 2 list calls after cache invalidation, got %d", listCalls.Load())
	}
}

// Regression test for Astra M5: Create verification must match directoryScopeId (not just principal & role).
func TestDirectoryRoleAssignment_CreateVerifiesScope(t *testing.T) {
	roleID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeee99"
	principalID := "11111111-1111-1111-1111-111111111199"
	auScope := "/administrativeUnits/99999999-9999-9999-9999-999999999999"
	createdID := "ScopeCheckId-1"

	var getCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/roleManagement/directory/roleAssignments":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":               createdID,
				"principalId":      principalID,
				"roleDefinitionId": roleID,
				"directoryScopeId": auScope,
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/roleManagement/directory/roleAssignments/"+createdID:
			n := getCalls.Add(1)
			scope := "/"
			if n >= 2 {
				scope = auScope
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":               createdID,
				"principalId":      principalID,
				"roleDefinitionId": roleID,
				"directoryScopeId": scope,
			})

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := directoryRoleAssignmentResource()
	meta := buildMockDirectoryRolesClient(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"role_id":             roleID,
		"principal_object_id": principalID,
		"directory_scope_id":  auScope,
	})
	if diags := res.CreateContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("Create failed: %v", diags)
	}
	// Call 1 returned mismatched "/" (rejected); calls 2 & 3 returned matching auScope (2 consecutive hits).
	if getCalls.Load() != 3 {
		t.Fatalf("expected 3 GETs (1 scope mismatch + 2 consecutive matching scopes), got %d", getCalls.Load())
	}
	if got := d.Get("directory_scope_id").(string); got != auScope {
		t.Fatalf("expected directory_scope_id %q, got %q", auScope, got)
	}
}
