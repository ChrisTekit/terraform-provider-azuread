// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package approleassignments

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

	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/stable"
	"github.com/hashicorp/go-azure-sdk/sdk/environments"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-provider-azuread/internal/clients"
	"github.com/hashicorp/terraform-provider-azuread/internal/common"
	arclient "github.com/hashicorp/terraform-provider-azuread/internal/services/approleassignments/client"
)

func buildMockAppRoleAssignmentsClient(t *testing.T, srv *httptest.Server) *clients.Client {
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
	c, err := arclient.NewClient(opts)
	if err != nil {
		t.Fatalf("building app role assignments client: %v", err)
	}
	return &clients.Client{
		TenantID:           opts.TenantID,
		AppRoleAssignments: c,
	}
}

func TestAppRoleAssignment_CoalescedCacheBoundedPagingAndCaseSensitiveIDs(t *testing.T) {
	spID := "11111111-1111-1111-1111-111111111111"
	roleID := "22222222-2222-2222-2222-222222222222"
	// Distinct base64-like IDs differing only in case MUST NOT collide in ReadCache.
	idUpper := "AbCdEf123456"
	idLower := "abcdef123456"
	idPage2 := "Page2Item001"
	idPage3 := "Page3Overflow"
	idMissing := "GoneItem9999"

	byID := map[string]map[string]interface{}{
		idUpper: {
			"id":                   idUpper,
			"appRoleId":            roleID,
			"principalId":          "33333333-3333-3333-3333-333333333301",
			"principalDisplayName": "Principal Upper",
			"principalType":        "Group",
			"resourceId":           spID,
			"resourceDisplayName":  "Target App",
		},
		idLower: {
			"id":                   idLower,
			"appRoleId":            roleID,
			"principalId":          "33333333-3333-3333-3333-333333333302",
			"principalDisplayName": "Principal Lower",
			"principalType":        "ServicePrincipal",
			"resourceId":           spID,
			"resourceDisplayName":  "Target App",
		},
		idPage2: {
			"id":                   idPage2,
			"appRoleId":            roleID,
			"principalId":          "33333333-3333-3333-3333-333333333303",
			"principalDisplayName": "Principal Page2",
			"principalType":        "User",
			"resourceId":           spID,
			"resourceDisplayName":  "Target App",
		},
		idPage3: {
			"id":                   idPage3,
			"appRoleId":            roleID,
			"principalId":          "33333333-3333-3333-3333-333333333304",
			"principalDisplayName": "Principal Page3",
			"principalType":        "Group",
			"resourceId":           spID,
			"resourceDisplayName":  "Target App",
		},
	}

	var listPageCalls, directGetCalls atomic.Int32
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/servicePrincipals/"+spID+"/appRoleAssignedTo":
			listPageCalls.Add(1)
			page := r.URL.Query().Get("page")
			switch page {
			case "":
				if got := r.URL.Query().Get("$top"); got != "999" {
					t.Errorf("expected $top=999, got %q", got)
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value":           []interface{}{byID[idUpper], byID[idLower]},
					"@odata.nextLink": srvURL + "/v1.0/servicePrincipals/" + spID + "/appRoleAssignedTo?page=2",
				})
			case "2":
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value":           []interface{}{byID[idPage2]},
					"@odata.nextLink": srvURL + "/v1.0/servicePrincipals/" + spID + "/appRoleAssignedTo?page=3",
				})
			default:
				t.Errorf("bounded pager should not fetch page %q", page)
				w.WriteHeader(http.StatusInternalServerError)
			}

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1.0/servicePrincipals/"+spID+"/appRoleAssignedTo/"):
			directGetCalls.Add(1)
			itemID := strings.TrimPrefix(r.URL.Path, "/v1.0/servicePrincipals/"+spID+"/appRoleAssignedTo/")
			item, ok := byID[itemID]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(item)

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	res := appRoleAssignmentResource()
	meta := buildMockAppRoleAssignmentsClient(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Concurrent reads of 3 assignments on pages 1-2 coalesce into 1 bounded list (2 page requests).
	var wg sync.WaitGroup
	ids := []string{idUpper, idLower, idPage2}
	datas := make([]*schema.ResourceData, len(ids))
	for i, itemID := range ids {
		wg.Add(1)
		go func(idx int, aid string) {
			defer wg.Done()
			d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{})
			d.SetId(stable.NewServicePrincipalIdAppRoleAssignedToID(spID, aid).ID())
			if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
				t.Errorf("Read(%s) failed: %v", aid, diags)
			}
			datas[idx] = d
		}(i, itemID)
	}
	wg.Wait()

	if got := listPageCalls.Load(); got != 2 {
		t.Fatalf("expected 2 bounded page requests (page 1 + page 2), got %d", got)
	}
	if got := directGetCalls.Load(); got != 0 {
		t.Fatalf("expected 0 direct GETs for cached items, got %d", got)
	}
	if got := datas[0].Get("principal_display_name").(string); got != "Principal Upper" {
		t.Fatalf("idUpper got %q, want Principal Upper", got)
	}
	if got := datas[1].Get("principal_display_name").(string); got != "Principal Lower" {
		t.Fatalf("idLower got %q, want Principal Lower", got)
	}

	// Item beyond page 2 falls back cleanly to 1 direct GET.
	dPage3 := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{})
	dPage3.SetId(stable.NewServicePrincipalIdAppRoleAssignedToID(spID, idPage3).ID())
	if diags := res.ReadContext(ctx, dPage3, meta); diags.HasError() {
		t.Fatalf("Read(page3) failed: %v", diags)
	}
	if got := dPage3.Get("principal_display_name").(string); got != "Principal Page3" {
		t.Fatalf("page3 fallback got %q, want Principal Page3", got)
	}

	// Missing item confirms 404 directly before removing from state.
	dGone := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{})
	dGone.SetId(stable.NewServicePrincipalIdAppRoleAssignedToID(spID, idMissing).ID())
	if diags := res.ReadContext(ctx, dGone, meta); diags.HasError() {
		t.Fatalf("Read(missing) failed: %v", diags)
	}
	if dGone.Id() != "" {
		t.Fatalf("expected missing assignment to be removed from state, got %q", dGone.Id())
	}
	if got := directGetCalls.Load(); got != 2 {
		t.Fatalf("expected 2 direct GETs (page3 + missing), got %d", got)
	}
}

func TestAppRoleAssignment_CreateReusesPostResponseAndInvalidatesCache(t *testing.T) {
	spID := "11111111-1111-1111-1111-111111111111"
	principalID := "33333333-3333-3333-3333-333333333333"
	roleID := "22222222-2222-2222-2222-222222222222"
	createdID := "CreatedAssign01"

	var spGetCalls, postCalls, directGetCalls, deleteCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/servicePrincipals/"+spID:
			spGetCalls.Add(1)
			if got := r.URL.Query().Get("$select"); got != "id" {
				t.Errorf("expected SP pre-check $select=id, got %q", got)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": spID})

		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/servicePrincipals/"+spID+"/appRoleAssignedTo":
			postCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":                   createdID,
				"appRoleId":            roleID,
				"principalId":          principalID,
				"principalDisplayName": "App Reader Group",
				"principalType":        "Group",
				"resourceId":           spID,
				"resourceDisplayName":  "Target API",
			})

		case r.Method == http.MethodGet && r.URL.Path == fmt.Sprintf("/v1.0/servicePrincipals/%s/appRoleAssignedTo/%s", spID, createdID):
			directGetCalls.Add(1)
			w.WriteHeader(http.StatusInternalServerError)

		case r.Method == http.MethodDelete && r.URL.Path == fmt.Sprintf("/v1.0/servicePrincipals/%s/appRoleAssignedTo/%s", spID, createdID):
			deleteCalls.Add(1)
			w.WriteHeader(http.StatusNoContent)

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := appRoleAssignmentResource()
	meta := buildMockAppRoleAssignmentsClient(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"app_role_id":         roleID,
		"principal_object_id": principalID,
		"resource_object_id":  spID,
	})
	if diags := res.CreateContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("Create failed: %v", diags)
	}
	if spGetCalls.Load() != 1 || postCalls.Load() != 1 || directGetCalls.Load() != 0 {
		t.Fatalf("expected 1 SP GET + 1 POST + 0 post-create GETs, got %d/%d/%d", spGetCalls.Load(), postCalls.Load(), directGetCalls.Load())
	}
	if got := d.Get("principal_display_name").(string); got != "App Reader Group" {
		t.Fatalf("principal_display_name = %q, want App Reader Group", got)
	}

	if diags := res.DeleteContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("Delete failed: %v", diags)
	}
	if deleteCalls.Load() != 1 {
		t.Fatalf("expected 1 DELETE, got %d", deleteCalls.Load())
	}
}

// Regression test for Astra H6 & M8:
// - Partial POST response + transient 404 on verification GET retains d.Id() and retries cleanly.
// - HTTP 400 on $top=999 remembers DisableListTop and retries without $top.
func TestAppRoleAssignment_PartialPostRetryAndTop400Fallback(t *testing.T) {
	spID := "11111111-1111-1111-1111-111111111199"
	principalID := "33333333-3333-3333-3333-333333333399"
	roleID := "22222222-2222-2222-2222-222222222299"
	createdID := "PartialPostId01"

	var getAttempts, topBadRequests, noTopListCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/servicePrincipals/"+spID:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": spID})

		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/servicePrincipals/"+spID+"/appRoleAssignedTo":
			// Omit principalDisplayName so Create falls back to WaitUntil verification.
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":         createdID,
				"appRoleId":  roleID,
				"principalId": principalID,
				"resourceId": spID,
			})

		case r.Method == http.MethodGet && r.URL.Path == fmt.Sprintf("/v1.0/servicePrincipals/%s/appRoleAssignedTo/%s", spID, createdID):
			if getAttempts.Add(1) == 1 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":                   createdID,
				"appRoleId":            roleID,
				"principalId":          principalID,
				"principalDisplayName": "Resolved Name",
				"principalType":        "Group",
				"resourceId":           spID,
				"resourceDisplayName":  "Target API",
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/servicePrincipals/"+spID+"/appRoleAssignedTo":
			if r.URL.Query().Get("$top") != "" {
				topBadRequests.Add(1)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			noTopListCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{
						"id":                   createdID,
						"appRoleId":            roleID,
						"principalId":          principalID,
						"principalDisplayName": "Resolved Name",
						"principalType":        "Group",
						"resourceId":           spID,
						"resourceDisplayName":  "Target API",
					},
				},
			})

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := appRoleAssignmentResource()
	meta := buildMockAppRoleAssignmentsClient(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"app_role_id":         roleID,
		"principal_object_id": principalID,
		"resource_object_id":  spID,
	})
	if diags := res.CreateContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("Create failed on transient 404 after partial POST: %v", diags)
	}
	if d.Id() == "" || d.Get("principal_display_name").(string) != "Resolved Name" {
		t.Fatalf("expected retained ID and resolved display name, got id=%q name=%q", d.Id(), d.Get("principal_display_name"))
	}

	// Read triggers $top=999 -> 400 -> remembers DisableListTop and succeeds without $top.
	if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("Read failed on $top 400 fallback: %v", diags)
	}
	meta.AppRoleAssignments.AppRoleAssignmentCache.Invalidate(spID)
	if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("second Read failed: %v", diags)
	}
	if topBadRequests.Load() != 1 || noTopListCalls.Load() != 2 {
		t.Fatalf("expected 1 $top 400 probe then 2 no-$top lists, got bad=%d noTop=%d", topBadRequests.Load(), noTopListCalls.Load())
	}
}
