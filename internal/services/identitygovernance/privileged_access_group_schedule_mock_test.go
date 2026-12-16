// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package identitygovernance

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/hashicorp/go-azure-sdk/sdk/odata"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"github.com/hashicorp/terraform-provider-azuread/internal/clients"
	"github.com/hashicorp/terraform-provider-azuread/internal/common"
	"github.com/hashicorp/terraform-provider-azuread/internal/sdk"
	igclient "github.com/hashicorp/terraform-provider-azuread/internal/services/identitygovernance/client"
)

func buildMockIGClient(t *testing.T, srv *httptest.Server, tr http.RoundTripper) *clients.Client {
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
	ig, err := igclient.NewClient(opts)
	if err != nil {
		t.Fatalf("building identitygovernance client: %v", err)
	}
	return &clients.Client{
		TenantID:           opts.TenantID,
		IdentityGovernance: ig,
	}
}

func makeUUID(prefix, n int) string {
	return fmt.Sprintf("%08d-0000-4000-8000-%012d", prefix, n)
}

// TestPrivilegedAccessGroupAssignmentSchedule_DCS720WorkloadRefresh replays the exact
// DCS workload shape (720 permanent active schedules across 348 groups and 98 distinct
// principals at Terraform's default concurrency of 10) and asserts 98 Graph calls total.
func TestPrivilegedAccessGroupAssignmentSchedule_DCS720WorkloadRefresh(t *testing.T) {
	const (
		numSchedules  = 720
		numGroups     = 348
		numPrincipals = 98
		parallelism   = 10
	)

	type schedRecord struct {
		id          string
		groupID     string
		principalID string
	}

	records := make([]schedRecord, numSchedules)
	byPrincipal := make(map[string][]map[string]interface{}, numPrincipals)

	for i := 0; i < numSchedules; i++ {
		groupID := makeUUID(1, (i%numGroups)+1)
		principalID := makeUUID(2, (i%numPrincipals)+1)
		schedGUID := makeUUID(3, i+1)
		fullID := fmt.Sprintf("%s_member_%s", groupID, schedGUID)
		records[i] = schedRecord{id: fullID, groupID: groupID, principalID: principalID}
		byPrincipal[principalID] = append(byPrincipal[principalID], map[string]interface{}{
			"id":             fullID,
			"groupId":        groupID,
			"principalId":    principalID,
			"accessId":       "member",
			"assignmentType": "Assigned",
			"memberType":     "Direct",
			"status":         "Provisioned",
			"scheduleInfo": map[string]interface{}{
				"startDateTime": "2026-01-01T00:00:00Z",
				"expiration": map[string]interface{}{
					"type": "noExpiration",
				},
			},
		})
	}

	var listByPrincipalCalls, getScheduleCalls, listRequestCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules":
			listByPrincipalCalls.Add(1)
			if gotSelect := r.URL.Query().Get("$select"); gotSelect != "id,groupId,principalId,accessId,status,scheduleInfo" {
				t.Errorf("expected $select=id,groupId,principalId,accessId,status,scheduleInfo, got %q", gotSelect)
			}
			filter := r.URL.Query().Get("$filter")
			const prefix = "principalId eq '"
			if !strings.HasPrefix(filter, prefix) || !strings.HasSuffix(filter, "'") {
				t.Errorf("unexpected schedule list filter: %q", filter)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			pid := strings.TrimSuffix(strings.TrimPrefix(filter, prefix), "'")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": byPrincipal[pid]})

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/"):
			getScheduleCalls.Add(1)
			w.WriteHeader(http.StatusNotFound)

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
			listRequestCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": []interface{}{}})

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupAssignmentScheduleResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}

	meta := buildMockIGClient(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	workCh := make(chan schedRecord, numSchedules)
	for _, rec := range records {
		workCh <- rec
	}
	close(workCh)

	var wg sync.WaitGroup
	var errCount atomic.Int32
	for w := 0; w < parallelism; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for rec := range workCh {
				d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
					"group_id":             rec.groupID,
					"principal_id":         rec.principalID,
					"assignment_type":      "member",
					"permanent_assignment": true,
					"justification":        "Role-group membership managed by Terraform",
				})
				d.SetId(rec.id)
				diags := res.ReadContext(ctx, d, meta)
				if diags.HasError() {
					t.Errorf("read failed for %s: %v", rec.id, diags)
					errCount.Add(1)
					continue
				}
				if !d.Get("permanent_assignment").(bool) {
					t.Errorf("expected permanent_assignment=true for %s", rec.id)
				}
				if got := d.Get("justification").(string); got != "Role-group membership managed by Terraform" {
					t.Errorf("expected preserved justification for %s, got %q", rec.id, got)
				}
				if got := d.Get("status").(string); got != "Provisioned" {
					t.Errorf("expected status=Provisioned for %s, got %q", rec.id, got)
				}
			}
		}()
	}
	wg.Wait()

	if errCount.Load() != 0 {
		t.Fatalf("had %d read errors", errCount.Load())
	}
	if got := listByPrincipalCalls.Load(); got != numPrincipals {
		t.Fatalf("expected exactly %d principal-scoped schedule list calls, got %d", numPrincipals, got)
	}
	if got := getScheduleCalls.Load(); got != 0 {
		t.Fatalf("expected 0 direct schedule GET calls on healthy cache, got %d", got)
	}
	if got := listRequestCalls.Load(); got != 0 {
		t.Fatalf("expected 0 assignmentScheduleRequests calls on steady-state 200 OK, got %d", got)
	}
}

func TestPrivilegedAccessGroupAssignmentSchedule_CreateUpdateAndOutOfBandRemoval(t *testing.T) {
	groupID := makeUUID(10, 1)
	principalID := makeUUID(20, 1)
	schedGUID := makeUUID(30, 1)
	fullID := fmt.Sprintf("%s_member_%s", groupID, schedGUID)
	reqID := makeUUID(40, 1)

	var mu sync.Mutex
	exists := false
	isPermanent := false
	endDateTime := "2027-06-01T00:00:00Z"
	staleUpdateReadsRemaining := 0
	requestHistory := []map[string]interface{}{}

	var postCalls, getCalls, listReqCalls, listSchedCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
			postCalls.Add(1)
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			action, _ := body["action"].(string)

			mu.Lock()
			if action == "adminAssign" {
				exists = true
				isPermanent = false
				reqObj := map[string]interface{}{
					"id":               reqID,
					"action":           "adminAssign",
					"accessId":         "member",
					"groupId":          groupID,
					"principalId":      principalID,
					"targetScheduleId": fullID,
					"status":           "Provisioned",
					"justification":    body["justification"],
					"createdDateTime":  "2026-12-15T10:00:00Z",
					"scheduleInfo":     body["scheduleInfo"],
				}
				requestHistory = append(requestHistory, reqObj)
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(reqObj)
				return
			}
			if action == "adminUpdate" {
				// Simulate 1 stale GET returning the old expiration before permanent takes effect.
				isPermanent = true
				staleUpdateReadsRemaining = 1
				reqObj := map[string]interface{}{
					"id":               makeUUID(40, 2),
					"action":           "adminUpdate",
					"accessId":         "member",
					"groupId":          groupID,
					"principalId":      principalID,
					"targetScheduleId": fullID,
					"status":           "Provisioned",
					"justification":    body["justification"],
					"createdDateTime":  "2026-12-15T10:05:00Z",
					"scheduleInfo":     body["scheduleInfo"],
				}
				requestHistory = append(requestHistory, reqObj)
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(reqObj)
				return
			}
			mu.Unlock()
			w.WriteHeader(http.StatusBadRequest)

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/"+fullID:
			getCalls.Add(1)
			mu.Lock()
			if !exists {
				mu.Unlock()
				w.WriteHeader(http.StatusNotFound)
				return
			}
			exp := map[string]interface{}{"type": "afterDateTime", "endDateTime": endDateTime}
			if isPermanent {
				if staleUpdateReadsRemaining > 0 {
					staleUpdateReadsRemaining--
				} else {
					exp = map[string]interface{}{"type": "noExpiration"}
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":          fullID,
				"groupId":     groupID,
				"principalId": principalID,
				"accessId":    "member",
				"status":      "Provisioned",
				"scheduleInfo": map[string]interface{}{
					"startDateTime": "2026-12-15T10:00:00Z",
					"expiration":    exp,
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules":
			listSchedCalls.Add(1)
			mu.Lock()
			list := []map[string]interface{}{}
			if exists {
				exp := map[string]interface{}{"type": "afterDateTime", "endDateTime": endDateTime}
				if isPermanent {
					exp = map[string]interface{}{"type": "noExpiration"}
				}
				list = append(list, map[string]interface{}{
					"id":          fullID,
					"groupId":     groupID,
					"principalId": principalID,
					"accessId":    "member",
					"status":      "Provisioned",
					"scheduleInfo": map[string]interface{}{
						"startDateTime": "2026-12-15T10:00:00Z",
						"expiration":    exp,
					},
				})
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": list})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
			listReqCalls.Add(1)
			mu.Lock()
			hist := append([]map[string]interface{}(nil), requestHistory...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": hist})

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupAssignmentScheduleResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}
	meta := buildMockIGClient(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1) Create: 1 POST + 1 GET + 0 post-Create Read calls = 2 calls total, 0s wait.
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_id":        groupID,
		"principal_id":    principalID,
		"assignment_type": "member",
		"expiration_date": endDateTime,
		"justification":   "Initial",
	})
	diags := res.CreateContext(ctx, d, meta)
	if diags.HasError() {
		t.Fatalf("create failed: %v", diags)
	}
	if postCalls.Load() != 1 || getCalls.Load() != 1 || listReqCalls.Load() != 0 {
		t.Fatalf("expected 1 POST, 1 GET, 0 request lists on Create; got post=%d get=%d listReq=%d", postCalls.Load(), getCalls.Load(), listReqCalls.Load())
	}

	// 2) Update to permanent: mock returns 1 stale GET, then NoExpiration -> must poll twice and succeed!
	dUpdate := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_id":             groupID,
		"principal_id":         principalID,
		"assignment_type":      "member",
		"permanent_assignment": true,
		"justification":        "Now permanent",
	})
	dUpdate.SetId(fullID)
	diags = res.UpdateContext(ctx, dUpdate, meta)
	if diags.HasError() {
		t.Fatalf("update failed: %v", diags)
	}
	if !dUpdate.Get("permanent_assignment").(bool) {
		t.Fatalf("expected permanent_assignment=true after update")
	}
	if postCalls.Load() != 2 || getCalls.Load() != 3 || listReqCalls.Load() != 0 {
		t.Fatalf("expected 2 POST, 3 GET (1 create + 2 update), 0 request lists; got post=%d get=%d listReq=%d", postCalls.Load(), getCalls.Load(), listReqCalls.Load())
	}

	// 3) Out-of-band removal: schedule disappears (404), while old Provisioned request history still exists!
	// v3.9.0 silently masked this drift; our Read MUST call MarkAsGone (Id() == "").
	mu.Lock()
	exists = false
	mu.Unlock()
	meta.IdentityGovernance.AssignmentScheduleCache.Invalidate(principalID)

	diags = res.ReadContext(ctx, dUpdate, meta)
	if diags.HasError() {
		t.Fatalf("read after OOB removal failed: %v", diags)
	}
	if dUpdate.Id() != "" {
		t.Fatalf("expected resource to be marked gone after OOB removal, got ID %q", dUpdate.Id())
	}
}

func TestPrivilegedAccessGroupAssignmentSchedule_PendingApprovalCreateAndCancelUsesRequestUUID(t *testing.T) {
	groupID := makeUUID(50, 1)
	principalID := makeUUID(60, 1)
	schedGUID := makeUUID(70, 1)
	fullID := fmt.Sprintf("%s_member_%s", groupID, schedGUID)
	requestUUID := makeUUID(80, 99)

	var canceledPath atomic.Value
	var getScheduleCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":               requestUUID,
				"action":           "adminAssign",
				"accessId":         "member",
				"groupId":          groupID,
				"principalId":      principalID,
				"targetScheduleId": fullID,
				"status":           PrivilegedAccessGroupScheduleRequestStatusPendingApproval,
				"justification":    "Needs approval",
				"createdDateTime":  "2026-12-15T12:00:00Z",
				"scheduleInfo": map[string]interface{}{
					"startDateTime": "2026-12-15T12:00:00Z",
					"expiration":    map[string]interface{}{"type": "noExpiration"},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{
						"id":               requestUUID,
						"action":           "adminAssign",
						"accessId":         "member",
						"groupId":          groupID,
						"principalId":      principalID,
						"targetScheduleId": fullID,
						"status":           PrivilegedAccessGroupScheduleRequestStatusPendingApproval,
						"createdDateTime":  "2026-12-15T12:00:00Z",
					},
				},
			})

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/cancel"):
			canceledPath.Store(r.URL.Path)
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules"):
			getScheduleCalls.Add(1)
			w.WriteHeader(http.StatusNotFound)

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupAssignmentScheduleResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}
	meta := buildMockIGClient(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_id":             groupID,
		"principal_id":         principalID,
		"assignment_type":      "member",
		"permanent_assignment": true,
		"justification":        "Needs approval",
	})
	diags := res.CreateContext(ctx, d, meta)
	if diags.HasError() {
		t.Fatalf("pending approval create failed: %v", diags)
	}
	if getScheduleCalls.Load() != 0 {
		t.Fatalf("expected 0 schedule GET polls while PendingApproval, got %d", getScheduleCalls.Load())
	}
	if got := d.Get("status").(string); got != PrivilegedAccessGroupScheduleRequestStatusPendingApproval {
		t.Fatalf("expected PendingApproval status, got %q", got)
	}

	// Delete must cancel using the request UUID, NOT targetScheduleId.
	diags = res.DeleteContext(ctx, d, meta)
	if diags.HasError() {
		t.Fatalf("delete/cancel failed: %v", diags)
	}
	wantPath := fmt.Sprintf("/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests/%s/cancel", requestUUID)
	if got, _ := canceledPath.Load().(string); got != wantPath {
		t.Fatalf("expected cancel path %q, got %q", wantPath, got)
	}
}

func TestPrivilegedAccessGroupAssignmentSchedule_UnexpectedCacheMissConfirmsDirectGET(t *testing.T) {
	groupID := makeUUID(90, 1)
	principalID := makeUUID(91, 1)
	schedGUID := makeUUID(92, 1)
	fullID := fmt.Sprintf("%s_member_%s", groupID, schedGUID)

	var directGETCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules":
			// Simulate stale principal listing missing the schedule.
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": []interface{}{}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/"+fullID:
			directGETCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":          fullID,
				"groupId":     groupID,
				"principalId": principalID,
				"accessId":    "member",
				"status":      "Provisioned",
				"scheduleInfo": map[string]interface{}{
					"startDateTime": "2026-12-15T00:00:00Z",
					"expiration":    map[string]interface{}{"type": "noExpiration"},
				},
			})
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupAssignmentScheduleResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_id":             groupID,
		"principal_id":         principalID,
		"assignment_type":      "member",
		"permanent_assignment": true,
	})
	d.SetId(fullID)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	diags := res.ReadContext(ctx, d, buildMockIGClient(t, srv, nil))
	if diags.HasError() {
		t.Fatalf("unexpected error: %v", diags)
	}
	if directGETCalls.Load() != 1 {
		t.Fatalf("expected 1 direct GET confirmation on unexpected cache miss, got %d", directGETCalls.Load())
	}
	if d.Id() != fullID {
		t.Fatalf("expected resource preserved (no false disappearance), got ID %q", d.Id())
	}
}

// Regression test for C1: failed adminRemove must error (never silently forget active access).
func TestPrivilegedAccessGroupAssignmentSchedule_FailedRemoveErrorsAndActiveRemoveVerifiesGone(t *testing.T) {
	groupID := makeUUID(101, 1)
	principalID := makeUUID(102, 1)
	schedGUID := makeUUID(103, 1)
	fullID := fmt.Sprintf("%s_member_%s", groupID, schedGUID)

	var mu sync.Mutex
	failRemove := true
	active := true

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/"+fullID:
			mu.Lock()
			isActive := active
			mu.Unlock()
			if !isActive {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":          fullID,
				"groupId":     groupID,
				"principalId": principalID,
				"accessId":    "member",
				"status":      "Provisioned",
				"scheduleInfo": map[string]interface{}{
					"startDateTime": "2026-12-15T00:00:00Z",
					"expiration":    map[string]interface{}{"type": "noExpiration"},
				},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
			mu.Lock()
			shouldFail := failRemove
			if !shouldFail {
				active = false
			}
			mu.Unlock()
			status := PrivilegedAccessGroupScheduleRequestStatusRevoked
			if shouldFail {
				status = PrivilegedAccessGroupScheduleRequestStatusFailed
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":               makeUUID(104, 1),
				"action":           "adminRemove",
				"accessId":         "member",
				"groupId":          groupID,
				"principalId":      principalID,
				"targetScheduleId": fullID,
				"status":           status,
			})

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupAssignmentScheduleResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}
	meta := buildMockIGClient(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_id":             groupID,
		"principal_id":         principalID,
		"assignment_type":      "member",
		"permanent_assignment": true,
		"status":               PrivilegedAccessGroupScheduleRequestStatusProvisioned,
	})
	d.SetId(fullID)

	// 1) Failed adminRemove MUST return an error.
	if diags := res.DeleteContext(ctx, d, meta); !diags.HasError() {
		t.Fatalf("expected error when adminRemove returns status=Failed")
	}

	// 2) Successful adminRemove that transitions schedule to 404 MUST succeed.
	mu.Lock()
	failRemove = false
	mu.Unlock()
	if diags := res.DeleteContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("expected clean delete after removal verified 404, got %v", diags)
	}
}

// Regression test for H1: P30D -> P45D duration update must reject stale 30-day afterDateTime
// and poll until the 45-day expiration is observed.
func TestPrivilegedAccessGroupAssignmentSchedule_DurationUpdateRejectsStaleSpan(t *testing.T) {
	groupID := makeUUID(111, 1)
	principalID := makeUUID(112, 1)
	schedGUID := makeUUID(113, 1)
	fullID := fmt.Sprintf("%s_owner_%s", groupID, schedGUID)
	reqID := makeUUID(114, 1)

	var getCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":               reqID,
				"action":           "adminUpdate",
				"accessId":         "owner",
				"groupId":          groupID,
				"principalId":      principalID,
				"targetScheduleId": fullID,
				"status":           PrivilegedAccessGroupScheduleRequestStatusProvisioned,
				"justification":    "45 days",
				"scheduleInfo": map[string]interface{}{
					"startDateTime": "2027-01-01T00:00:00Z",
					"expiration":    map[string]interface{}{"type": "afterDuration", "duration": "P45D"},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/"+fullID:
			n := getCalls.Add(1)
			end := "2027-01-31T00:00:00Z" // stale 30-day span on poll 1
			if n >= 2 {
				end = "2027-02-15T00:00:00Z" // updated 45-day span on poll 2
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":          fullID,
				"groupId":     groupID,
				"principalId": principalID,
				"accessId":    "owner",
				"status":      "Provisioned",
				"scheduleInfo": map[string]interface{}{
					"startDateTime": "2027-01-01T00:00:00Z",
					"expiration":    map[string]interface{}{"type": "afterDateTime", "endDateTime": end},
				},
			})

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupAssignmentScheduleResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_id":        groupID,
		"principal_id":    principalID,
		"assignment_type": "owner",
		"duration":        "P45D",
		"justification":   "45 days",
	})
	d.SetId(fullID)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	diags := res.UpdateContext(ctx, d, buildMockIGClient(t, srv, nil))
	if diags.HasError() {
		t.Fatalf("update failed: %v", diags)
	}
	if getCalls.Load() != 2 {
		t.Fatalf("expected 2 schedule GETs (rejecting stale 30d span on poll 1), got %d", getCalls.Load())
	}
	if got := d.Get("expiration_date").(string); got != "2027-02-15T00:00:00Z" {
		t.Fatalf("expected updated 45d expiration_date, got %q", got)
	}
	if got := d.Get("duration").(string); got != "P45D" {
		t.Fatalf("expected duration=P45D, got %q", got)
	}
}

// Regression test for H4: rejected justification Update (HTTP 400) must preserve prior state
// across Diff/Apply/RefreshWithoutUpgrade rather than persisting the rejected value.
func TestPrivilegedAccessGroupAssignmentSchedule_RejectedUpdatePreservesPriorState(t *testing.T) {
	groupID := makeUUID(121, 1)
	principalID := makeUUID(122, 1)
	schedGUID := makeUUID(123, 1)
	fullID := fmt.Sprintf("%s_member_%s", groupID, schedGUID)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{"code": "BadRequest", "message": "Rejected update"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{
						"id":          fullID,
						"groupId":     groupID,
						"principalId": principalID,
						"accessId":    "member",
						"status":      "Provisioned",
						"scheduleInfo": map[string]interface{}{
							"startDateTime": "2026-12-15T00:00:00Z",
							"expiration":    map[string]interface{}{"type": "noExpiration"},
						},
					},
				},
			})
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupAssignmentScheduleResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}
	meta := buildMockIGClient(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	priorState := &terraform.InstanceState{
		ID: fullID,
		Attributes: map[string]string{
			"id":                   fullID,
			"group_id":             groupID,
			"principal_id":         principalID,
			"assignment_type":      "member",
			"permanent_assignment": "true",
			"justification":        "old",
			"start_date":           "2026-12-15T00:00:00Z",
			"status":               "Provisioned",
		},
	}
	newCfg := terraform.NewResourceConfigRaw(map[string]interface{}{
		"group_id":             groupID,
		"principal_id":         principalID,
		"assignment_type":      "member",
		"permanent_assignment": true,
		"justification":        "new",
	})

	diff, err := res.Diff(ctx, priorState, newCfg, meta)
	if err != nil {
		t.Fatalf("Diff failed: %v", err)
	}
	afterErrState, diags := res.Apply(ctx, priorState, diff, meta)
	if !diags.HasError() {
		t.Fatalf("expected HTTP 400 update error")
	}
	if got := afterErrState.Attributes["justification"]; got != "old" {
		t.Fatalf("expected prior justification 'old' preserved after failed update, got %q", got)
	}

	refreshed, diags := res.RefreshWithoutUpgrade(ctx, afterErrState, meta)
	if diags.HasError() {
		t.Fatalf("refresh failed: %v", diags)
	}
	if got := refreshed.Attributes["justification"]; got != "old" {
		t.Fatalf("expected justification 'old' after refresh, got %q", got)
	}
}

// Regression test for H6 + M3: async Denied request surfaces immediately via request UUID GET,
// and request list queries omit undocumented $orderby.
func TestPrivilegedAccessGroupAssignmentSchedule_AsyncDeniedRequestSurfacesAndNoOrderBy(t *testing.T) {
	groupID := makeUUID(131, 1)
	principalID := makeUUID(132, 1)
	schedGUID := makeUUID(133, 1)
	fullID := fmt.Sprintf("%s_member_%s", groupID, schedGUID)
	reqID := makeUUID(134, 1)

	var reqStatusChecks atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("$orderby") != "" {
			t.Errorf("unexpected undocumented $orderby query parameter: %q", r.URL.RawQuery)
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":               reqID,
				"action":           "adminAssign",
				"accessId":         "member",
				"groupId":          groupID,
				"principalId":      principalID,
				"targetScheduleId": fullID,
				"status":           PrivilegedAccessGroupScheduleRequestStatusPendingProvisioning,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/"+fullID:
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests/"+reqID:
			reqStatusChecks.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":               reqID,
				"targetScheduleId": fullID,
				"status":           PrivilegedAccessGroupScheduleRequestStatusDenied,
			})
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupAssignmentScheduleResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_id":             groupID,
		"principal_id":         principalID,
		"assignment_type":      "member",
		"permanent_assignment": true,
	})

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	diags := res.CreateContext(ctx, d, buildMockIGClient(t, srv, nil))
	if !diags.HasError() {
		t.Fatalf("expected error when async request transitions to Denied")
	}
	if reqStatusChecks.Load() == 0 {
		t.Fatalf("expected request UUID GET to detect async Denied transition")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("expected fast async failure detection, took %v", time.Since(start))
	}
}

// Eligibility schedule end-to-end CRUD + principal-cache isolation from assignment schedules.
func TestPrivilegedAccessGroupEligibilitySchedule_LifecycleAndCacheIsolation(t *testing.T) {
	groupID := makeUUID(141, 1)
	principalID := makeUUID(142, 1)
	schedGUID := makeUUID(143, 1)
	fullID := fmt.Sprintf("%s_owner_%s", groupID, schedGUID)
	reqID := makeUUID(144, 1)

	var mu sync.Mutex
	exists := false
	var listCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests":
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			if body["action"] == "adminRemove" {
				exists = false
			} else {
				exists = true
			}
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":               reqID,
				"action":           body["action"],
				"accessId":         "owner",
				"groupId":          groupID,
				"principalId":      principalID,
				"targetScheduleId": fullID,
				"status":           "Provisioned",
				"justification":    body["justification"],
				"scheduleInfo":     body["scheduleInfo"],
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/eligibilitySchedules/"+fullID:
			mu.Lock()
			ok := exists
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":          fullID,
				"groupId":     groupID,
				"principalId": principalID,
				"accessId":    "owner",
				"status":      "Provisioned",
				"scheduleInfo": map[string]interface{}{
					"startDateTime": "2026-12-15T00:00:00Z",
					"expiration":    map[string]interface{}{"type": "noExpiration"},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/eligibilitySchedules":
			listCalls.Add(1)
			mu.Lock()
			ok := exists
			mu.Unlock()
			items := []map[string]interface{}{}
			if ok {
				items = append(items, map[string]interface{}{
					"id":          fullID,
					"groupId":     groupID,
					"principalId": principalID,
					"accessId":    "owner",
					"status":      "Provisioned",
					"scheduleInfo": map[string]interface{}{
						"startDateTime": "2026-12-15T00:00:00Z",
						"expiration":    map[string]interface{}{"type": "noExpiration"},
					},
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": items})
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupEligibilityScheduleResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}
	meta := buildMockIGClient(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_id":             groupID,
		"principal_id":         principalID,
		"assignment_type":      "owner",
		"permanent_assignment": true,
		"justification":        "Eligible owner",
	})
	if diags := res.CreateContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("create failed: %v", diags)
	}
	// Two consecutive refreshes should share 1 principal-scoped eligibilitySchedules call.
	if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("read 1 failed: %v", diags)
	}
	if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("read 2 failed: %v", diags)
	}
	if listCalls.Load() != 1 {
		t.Fatalf("expected 1 cached eligibilitySchedules list call across 2 reads, got %d", listCalls.Load())
	}
	if diags := res.DeleteContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("delete failed: %v", diags)
	}
}

// Regression test for Astra H2, H3, M4 and Opus M2, M4:
// - Async Denied metadata-only update must fail even though the unchanged schedule already matches.
// - adminRemove 404 while schedule remains active must fail instead of returning success.
// - Principal listing failure falls back cleanly to direct schedule GET.
// - Duration matching fails closed on malformed durations, rejects PT30M->PT40M stale span, and equates P1D==PT24H.
func TestPrivilegedAccessGroupAssignmentSchedule_HardeningRegressions(t *testing.T) {
	groupID := makeUUID(151, 1)
	principalID := makeUUID(152, 1)
	schedGUID := makeUUID(153, 1)
	fullID := fmt.Sprintf("%s_member_%s", groupID, schedGUID)
	reqID := makeUUID(154, 1)

	var mode atomic.Int32 // 1=asyncDeniedUpdate, 2=remove404Active, 3=listErrFallback
	var directGetCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
			if mode.Load() == 2 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":               reqID,
				"action":           "adminUpdate",
				"accessId":         "member",
				"groupId":          groupID,
				"principalId":      principalID,
				"targetScheduleId": fullID,
				"status":           PrivilegedAccessGroupScheduleRequestStatusPendingProvisioning,
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests/"+reqID:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":               reqID,
				"targetScheduleId": fullID,
				"status":           PrivilegedAccessGroupScheduleRequestStatusDenied,
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules":
			w.WriteHeader(http.StatusBadRequest)

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/"+fullID:
			directGetCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":          fullID,
				"groupId":     groupID,
				"principalId": principalID,
				"accessId":    "member",
				"status":      "Provisioned",
				"scheduleInfo": map[string]interface{}{
					"startDateTime": "2026-12-15T00:00:00Z",
					"expiration":    map[string]interface{}{"type": "noExpiration"},
				},
			})

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupAssignmentScheduleResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}
	meta := buildMockIGClient(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Astra H2: async Denied justification-only update on an already-matching permanent schedule MUST fail.
	mode.Store(1)
	dUpdate := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_id":             groupID,
		"principal_id":         principalID,
		"assignment_type":      "member",
		"permanent_assignment": true,
		"justification":        "New rejected justification",
	})
	dUpdate.SetId(fullID)
	if diags := res.UpdateContext(ctx, dUpdate, meta); !diags.HasError() {
		t.Fatalf("expected Update to fail when PendingProvisioning request transitions to Denied")
	}

	// 2. Astra H3: adminRemove returning 404 while schedule GET is still active MUST fail.
	mode.Store(2)
	if diags := res.DeleteContext(ctx, dUpdate, meta); !diags.HasError() {
		t.Fatalf("expected Delete to fail when adminRemove returned 404 while schedule stayed active")
	}

	// 3. Opus M2: principal listing 400 falls back cleanly to direct schedule GET.
	mode.Store(3)
	directGetCalls.Store(0)
	if diags := res.ReadContext(ctx, dUpdate, meta); diags.HasError() {
		t.Fatalf("expected Read to fall back cleanly to direct GET on listing error, got: %v", diags)
	}
	if directGetCalls.Load() != 1 {
		t.Fatalf("expected 1 direct fallback GET, got %d", directGetCalls.Load())
	}

	// 4. Astra M4 + Opus M4: duration verification unit checks.
	if durationMatchesScheduleSpan("INVALID", "2026-12-15T00:00:00Z", "2026-12-15T01:00:00Z") {
		t.Fatalf("expected malformed duration to fail closed")
	}
	if durationMatchesScheduleSpan("PT40M", "2026-12-15T00:00:00Z", "2026-12-15T00:30:00Z") {
		t.Fatalf("expected PT40M to reject stale PT30M schedule span")
	}
	if !durationMatchesScheduleSpan("PT40M", "2026-12-15T00:00:00Z", "2026-12-15T00:40:00Z") {
		t.Fatalf("expected PT40M to accept exact 40m span")
	}
	if !iso8601ScheduleDurationsEqual("P1D", "PT24H") {
		t.Fatalf("expected P1D == PT24H")
	}
	// Opus v3 M1: accept both calendar (184d) and 30-day-month (180d) for P6M from March 1.
	if !durationMatchesScheduleSpan("P6M", "2026-03-01T00:00:00Z", "2026-09-01T00:00:00Z") {
		t.Fatalf("expected P6M to accept calendar 6-month end")
	}
	if !durationMatchesScheduleSpan("P6M", "2026-03-01T00:00:00Z", "2026-08-28T00:00:00Z") {
		t.Fatalf("expected P6M to accept fixed 180-day end")
	}
}

// Regression test for Opus v3 C1, H1, M2:
// - adminRemove returning status "Revoked" succeeds once schedule is gone.
// - PendingScheduleCreation -> ScheduleCreated succeeds on future-dated schedule Create.
// - Expired/vanished schedule (404 GET + Provisioned latest request + 400 on adminRemove) succeeds once absence is confirmed.
func TestPrivilegedAccessGroupAssignmentSchedule_RevokedRemoveScheduleCreatedAndExpiredDelete(t *testing.T) {
	groupID := makeUUID(161, 1)
	principalID := makeUUID(162, 1)
	schedGUID := makeUUID(163, 1)
	fullID := fmt.Sprintf("%s_member_%s", groupID, schedGUID)
	reqID := makeUUID(164, 1)

	var phase atomic.Int32 // 1=createScheduleCreated, 2=deleteRevoked, 3=deleteAlreadyExpired400
	var active atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
			switch phase.Load() {
			case 1:
				active.Store(true)
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":               reqID,
					"action":           "adminAssign",
					"accessId":         "member",
					"groupId":          groupID,
					"principalId":      principalID,
					"targetScheduleId": fullID,
					"status":           PrivilegedAccessGroupScheduleRequestStatusPendingScheduleCreation,
				})
			case 2:
				active.Store(false)
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":               makeUUID(165, 1),
					"action":           "adminRemove",
					"accessId":         "member",
					"groupId":          groupID,
					"principalId":      principalID,
					"targetScheduleId": fullID,
					"status":           PrivilegedAccessGroupScheduleRequestStatusRevoked,
				})
			case 3:
				// Simulate Graph returning 400 RoleAssignmentDoesNotExist for already-expired schedule.
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"error": map[string]interface{}{"code": "RoleAssignmentDoesNotExist", "message": "not found"},
				})
			}

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests/"+reqID:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":               reqID,
				"targetScheduleId": fullID,
				"status":           PrivilegedAccessGroupScheduleRequestStatusScheduleCreated,
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"value": []map[string]interface{}{
					{
						"id":               reqID,
						"action":           "adminAssign",
						"targetScheduleId": fullID,
						"createdDateTime":  "2026-12-15T00:00:00Z",
						"status":           PrivilegedAccessGroupScheduleRequestStatusProvisioned,
					},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": []interface{}{}})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/"+fullID:
			if !active.Load() {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":          fullID,
				"groupId":     groupID,
				"principalId": principalID,
				"accessId":    "member",
				"status":      "Provisioned",
				"scheduleInfo": map[string]interface{}{
					"startDateTime": "2027-01-01T00:00:00Z",
					"expiration":    map[string]interface{}{"type": "noExpiration"},
				},
			})

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupAssignmentScheduleResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}
	meta := buildMockIGClient(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. H1: PendingScheduleCreation -> ScheduleCreated must succeed.
	phase.Store(1)
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
		"group_id":             groupID,
		"principal_id":         principalID,
		"assignment_type":      "member",
		"permanent_assignment": true,
		"start_date":           "2027-01-01T00:00:00Z",
	})
	if diags := res.CreateContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("Create failed on PendingScheduleCreation -> ScheduleCreated: %v", diags)
	}

	// 2. C1: Delete receiving status "Revoked" from adminRemove must succeed.
	phase.Store(2)
	if diags := res.DeleteContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("Delete failed on adminRemove status=Revoked: %v", diags)
	}

	// 3. M2: Delete of already-expired schedule (404 GET + Provisioned request + 400 RoleAssignmentDoesNotExist) must succeed.
	phase.Store(3)
	d.SetId(fullID)
	if diags := res.DeleteContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("Delete failed on already-expired schedule with adminRemove 400: %v", diags)
	}
}

// Regression test for Opus final H1/H2/M1 and Neon final H2:
// - adminRemove 400 ActiveDurationTooShort MUST fail closed (never drop state).
// - Granted request with 404 schedule waits for Provisioned then revokes strictly.
// - Read receiving status=Revoked schedule immediately marks resource gone.
// - Read receiving 404 + expired ScheduleCreated request marks resource gone.
func TestPrivilegedAccessGroupAssignmentSchedule_FinalSafetyAuditRegressions(t *testing.T) {
	groupID := makeUUID(171, 1)
	principalID := makeUUID(172, 1)
	schedGUID := makeUUID(173, 1)
	fullID := fmt.Sprintf("%s_member_%s", groupID, schedGUID)
	reqID := makeUUID(174, 1)

	var scenario atomic.Int32 // 1=activeDurationTooShort, 2=grantedThenProvisioned, 3=readRevokedStatus, 4=readExpiredScheduleCreated
	var grantedPolls atomic.Int32
	var revokedCalled atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": []interface{}{}})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/"+fullID:
			switch scenario.Load() {
			case 3:
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":          fullID,
					"groupId":     groupID,
					"principalId": principalID,
					"accessId":    "member",
					"status":      "Revoked",
					"scheduleInfo": map[string]interface{}{
						"startDateTime": "2026-01-01T00:00:00Z",
						"expiration":    map[string]interface{}{"type": "noExpiration"},
					},
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
			switch scenario.Load() {
			case 1:
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value": []map[string]interface{}{
						{"id": reqID, "action": "adminAssign", "targetScheduleId": fullID, "createdDateTime": "2026-12-15T00:00:00Z", "status": "Provisioned"},
					},
				})
			case 2:
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value": []map[string]interface{}{
						{"id": reqID, "action": "adminAssign", "targetScheduleId": fullID, "createdDateTime": "2026-12-15T00:00:00Z", "status": "Granted"},
					},
				})
			case 4:
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value": []map[string]interface{}{
						{
							"id":               reqID,
							"action":           "adminAssign",
							"targetScheduleId": fullID,
							"createdDateTime":  "2025-01-01T00:00:00Z",
							"status":           "ScheduleCreated",
							"scheduleInfo": map[string]interface{}{
								"startDateTime": "2025-01-01T00:00:00Z",
								"expiration":    map[string]interface{}{"type": "afterDateTime", "endDateTime": "2025-06-01T00:00:00Z"},
							},
						},
					},
				})
			}

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests/"+reqID:
			status := "Granted"
			if grantedPolls.Add(1) >= 2 {
				status = "Provisioned"
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":               reqID,
				"targetScheduleId": fullID,
				"status":           status,
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
			if scenario.Load() == 1 {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"error": map[string]interface{}{"code": "ActiveDurationTooShort", "message": "cannot remove within 5 minutes"},
				})
				return
			}
			revokedCalled.Store(true)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":               makeUUID(175, 1),
				"action":           "adminRemove",
				"targetScheduleId": fullID,
				"status":           "Revoked",
			})

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupAssignmentScheduleResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}
	meta := buildMockIGClient(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	makeData := func() *schema.ResourceData {
		d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
			"group_id":             groupID,
			"principal_id":         principalID,
			"assignment_type":      "member",
			"permanent_assignment": true,
		})
		d.SetId(fullID)
		return d
	}

	// 1. Opus H1: ActiveDurationTooShort MUST fail Delete (never silently drop state).
	scenario.Store(1)
	if diags := res.DeleteContext(ctx, makeData(), meta); !diags.HasError() {
		t.Fatalf("expected Delete to fail on 400 ActiveDurationTooShort")
	}

	// 2. Opus H2: Granted request waits until Provisioned, then issues adminRemove.
	scenario.Store(2)
	if diags := res.DeleteContext(ctx, makeData(), meta); diags.HasError() {
		t.Fatalf("expected Granted -> Provisioned Delete to succeed, got: %v", diags)
	}
	if !revokedCalled.Load() {
		t.Fatalf("expected Granted -> Provisioned Delete to call adminRemove")
	}

	// 3. Neon H2.1: Read receiving status=Revoked schedule marks resource gone.
	scenario.Store(3)
	dRevoked := makeData()
	if diags := res.ReadContext(ctx, dRevoked, meta); diags.HasError() {
		t.Fatalf("Read(revoked) failed: %v", diags)
	}
	if dRevoked.Id() != "" {
		t.Fatalf("expected Revoked schedule to be marked gone, got ID %q", dRevoked.Id())
	}

	// 4. Opus M1 + Neon H2.2: Read receiving 404 + expired ScheduleCreated marks resource gone.
	scenario.Store(4)
	meta.IdentityGovernance.AssignmentScheduleCache.InvalidateAll()
	dExpired := makeData()
	if diags := res.ReadContext(ctx, dExpired, meta); diags.HasError() {
		t.Fatalf("Read(expired ScheduleCreated) failed: %v", diags)
	}
	if dExpired.Id() != "" {
		t.Fatalf("expected expired ScheduleCreated schedule to be marked gone, got ID %q", dExpired.Id())
	}
}

func TestShouldRetainRequestWithoutSchedule(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	adminAssign := stable.ScheduleRequestActions_AdminAssign
	adminRemove := stable.ScheduleRequestActions_AdminRemove
	selfDeactivate := stable.ScheduleRequestActions_SelfDeactivate

	pastSchedule := &stable.RequestSchedule{
		StartDateTime: nullable.Value("2026-12-16T10:00:00Z"),
		Expiration: &stable.ExpirationPattern{
			Type: pointer.To(stable.ExpirationPatternType_NoExpiration),
		},
	}
	futureSchedule := &stable.RequestSchedule{
		StartDateTime: nullable.Value("2026-12-16T14:00:00Z"),
		Expiration: &stable.ExpirationPattern{
			Type: pointer.To(stable.ExpirationPatternType_NoExpiration),
		},
	}
	expiredSchedule := &stable.RequestSchedule{
		StartDateTime: nullable.Value("2026-12-15T10:00:00Z"),
		Expiration: &stable.ExpirationPattern{
			Type:        pointer.To(stable.ExpirationPatternType_AfterDateTime),
			EndDateTime: nullable.Value("2026-12-16T11:00:00Z"),
		},
	}

	cases := []struct {
		name      string
		status    string
		action    *stable.ScheduleRequestActions
		createdAt string
		schedule  *stable.RequestSchedule
		want      bool
	}{
		{
			name:      "removal action adminRemove is never retained",
			status:    PrivilegedAccessGroupScheduleRequestStatusPendingApproval,
			action:    &adminRemove,
			createdAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
			schedule:  futureSchedule,
			want:      false,
		},
		{
			name:      "removal action selfDeactivate is never retained",
			status:    PrivilegedAccessGroupScheduleRequestStatusGranted,
			action:    &selfDeactivate,
			createdAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
			schedule:  pastSchedule,
			want:      false,
		},
		{
			name:      "expired schedule is never retained even when pending",
			status:    PrivilegedAccessGroupScheduleRequestStatusPendingApproval,
			action:    &adminAssign,
			createdAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
			schedule:  expiredSchedule,
			want:      false,
		},
		{
			name:      "pending approval request is retained",
			status:    PrivilegedAccessGroupScheduleRequestStatusPendingApproval,
			action:    &adminAssign,
			createdAt: now.Add(-30 * time.Minute).Format(time.RFC3339),
			schedule:  pastSchedule,
			want:      true,
		},
		{
			name:      "pending schedule creation request is retained",
			status:    PrivilegedAccessGroupScheduleRequestStatusPendingScheduleCreation,
			action:    &adminAssign,
			createdAt: now.Add(-30 * time.Minute).Format(time.RFC3339),
			schedule:  pastSchedule,
			want:      true,
		},
		{
			name:      "Granted with recent createdDateTime (<10m) is retained",
			status:    PrivilegedAccessGroupScheduleRequestStatusGranted,
			action:    &adminAssign,
			createdAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
			schedule:  pastSchedule,
			want:      true,
		},
		{
			name:      "Granted created exactly 10m ago with past start is not retained",
			status:    PrivilegedAccessGroupScheduleRequestStatusGranted,
			action:    &adminAssign,
			createdAt: now.Add(-10 * time.Minute).Format(time.RFC3339),
			schedule:  pastSchedule,
			want:      false,
		},
		{
			name:      "Granted created >10m ago with past start is not retained",
			status:    PrivilegedAccessGroupScheduleRequestStatusGranted,
			action:    &adminAssign,
			createdAt: now.Add(-20 * time.Minute).Format(time.RFC3339),
			schedule:  pastSchedule,
			want:      false,
		},
		{
			name:      "Granted created >10m ago with future start is retained",
			status:    PrivilegedAccessGroupScheduleRequestStatusGranted,
			action:    &adminAssign,
			createdAt: now.Add(-2 * time.Hour).Format(time.RFC3339),
			schedule:  futureSchedule,
			want:      true,
		},
		{
			name:      "Granted with missing createdDateTime and no future start is not retained",
			status:    PrivilegedAccessGroupScheduleRequestStatusGranted,
			action:    &adminAssign,
			createdAt: "",
			schedule:  pastSchedule,
			want:      false,
		},
		{
			name:      "ScheduleCreated with future start is retained",
			status:    PrivilegedAccessGroupScheduleRequestStatusScheduleCreated,
			action:    &adminAssign,
			createdAt: now.Add(-2 * time.Hour).Format(time.RFC3339),
			schedule:  futureSchedule,
			want:      true,
		},
		{
			name:      "ScheduleCreated with past start is not retained",
			status:    PrivilegedAccessGroupScheduleRequestStatusScheduleCreated,
			action:    &adminAssign,
			createdAt: now.Add(-2 * time.Minute).Format(time.RFC3339),
			schedule:  pastSchedule,
			want:      false,
		},
		{
			name:      "ScheduleCreated with nil scheduleInfo is not retained",
			status:    PrivilegedAccessGroupScheduleRequestStatusScheduleCreated,
			action:    &adminAssign,
			createdAt: now.Add(-2 * time.Minute).Format(time.RFC3339),
			schedule:  nil,
			want:      false,
		},
		{
			name:      "Provisioned without visible schedule is not retained",
			status:    PrivilegedAccessGroupScheduleRequestStatusProvisioned,
			action:    &adminAssign,
			createdAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
			schedule:  pastSchedule,
			want:      false,
		},
		{
			name:      "Denied is not retained",
			status:    PrivilegedAccessGroupScheduleRequestStatusDenied,
			action:    &adminAssign,
			createdAt: now.Add(-1 * time.Minute).Format(time.RFC3339),
			schedule:  futureSchedule,
			want:      false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldRetainRequestWithoutSchedule(tc.status, tc.action, tc.createdAt, tc.schedule, now); got != tc.want {
				t.Fatalf("shouldRetainRequestWithoutSchedule(%q) = %v, want %v", tc.status, got, tc.want)
			}
		})
	}
}

func TestIsRemovalNotFoundError(t *testing.T) {
	makeOData := func(code string) *odata.OData {
		return &odata.OData{Error: &odata.Error{Code: pointer.To(code)}}
	}

	cases := []struct {
		name string
		o    *odata.OData
		err  error
		want bool
	}{
		{"RoleAssignmentDoesNotExist code", makeOData("RoleAssignmentDoesNotExist"), nil, true},
		{"RoleEligibilityDoesNotExist code mixed case", makeOData("  roleEligibilityDoesNotExist "), nil, true},
		{"ResourceNotFound code", makeOData("ResourceNotFound"), nil, true},
		{"ScheduleNotFound code", makeOData("ScheduleNotFound"), nil, true},
		{"DirectoryObjectNotFound code", makeOData("DirectoryObjectNotFound"), nil, true},
		{"ActiveDurationTooShort code must fail closed", makeOData("ActiveDurationTooShort"), errors.New("RoleAssignmentDoesNotExist"), false},
		{"ActiveDurationTooShort in err message must fail closed", nil, errors.New("ActiveDurationTooShort: assignment too new"), false},
		{"fallback err string RoleAssignmentDoesNotExist", nil, errors.New("unexpected status 400: RoleAssignmentDoesNotExist"), true},
		{"fallback err string RoleEligibilityDoesNotExist", nil, errors.New("unexpected status 400: RoleEligibilityDoesNotExist"), true},
		{"arbitrary policy error fails closed", makeOData("ValidationError"), errors.New("invalid request"), false},
		{"nil odata and nil err fails closed", nil, nil, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRemovalNotFoundError(tc.o, tc.err); got != tc.want {
				t.Fatalf("isRemovalNotFoundError() = %v, want %v", got, tc.want)
			}
		})
	}
}

// Regression test for Opus sign-off M2 / final L1:
// When Update submits adminUpdate and Graph returns a new targetScheduleId that
// later transitions to a terminal failure (Denied/Failed), Update MUST return an
// error AND restore the prior active schedule ID in Terraform state.
func TestPrivilegedAccessGroupSchedule_UpdateRestoresIDOnTerminalFailure(t *testing.T) {
	t.Run("assignment schedule", func(t *testing.T) {
		groupID := makeUUID(181, 1)
		principalID := makeUUID(182, 1)
		oldGUID := makeUUID(183, 1)
		newGUID := makeUUID(184, 1)
		oldID := fmt.Sprintf("%s_member_%s", groupID, oldGUID)
		newID := fmt.Sprintf("%s_member_%s", groupID, newGUID)
		reqID := makeUUID(185, 1)

		var reqPolls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":               reqID,
					"action":           "adminUpdate",
					"targetScheduleId": newID,
					"status":           PrivilegedAccessGroupScheduleRequestStatusPendingProvisioning,
				})

			case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests/"+reqID:
				status := PrivilegedAccessGroupScheduleRequestStatusPendingProvisioning
				if reqPolls.Add(1) >= 2 {
					status = PrivilegedAccessGroupScheduleRequestStatusDenied
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":               reqID,
					"action":           "adminUpdate",
					"targetScheduleId": newID,
					"status":           status,
				})

			case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/"+newID:
				w.WriteHeader(http.StatusNotFound)

			default:
				t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupAssignmentScheduleResource{})
		res, err := wrapper.Resource()
		if err != nil {
			t.Fatalf("wrapping resource: %v", err)
		}
		meta := buildMockIGClient(t, srv, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
			"group_id":             groupID,
			"principal_id":         principalID,
			"assignment_type":      "member",
			"permanent_assignment": true,
		})
		d.SetId(oldID)

		diags := res.UpdateContext(ctx, d, meta)
		if !diags.HasError() {
			t.Fatalf("expected Update to fail when async request becomes Denied")
		}
		if got := d.Id(); got != oldID {
			t.Fatalf("expected Update to restore old schedule ID %q on Denied failure, got %q", oldID, got)
		}
	})

	t.Run("eligibility schedule", func(t *testing.T) {
		groupID := makeUUID(186, 1)
		principalID := makeUUID(187, 1)
		oldGUID := makeUUID(188, 1)
		newGUID := makeUUID(189, 1)
		oldID := fmt.Sprintf("%s_member_%s", groupID, oldGUID)
		newID := fmt.Sprintf("%s_member_%s", groupID, newGUID)
		reqID := makeUUID(190, 1)

		var reqPolls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests":
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":               reqID,
					"action":           "adminUpdate",
					"targetScheduleId": newID,
					"status":           PrivilegedAccessGroupScheduleRequestStatusPendingProvisioning,
				})

			case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests/"+reqID:
				status := PrivilegedAccessGroupScheduleRequestStatusPendingProvisioning
				if reqPolls.Add(1) >= 2 {
					status = PrivilegedAccessGroupScheduleRequestStatusFailed
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":               reqID,
					"action":           "adminUpdate",
					"targetScheduleId": newID,
					"status":           status,
				})

			case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/eligibilitySchedules/"+newID:
				w.WriteHeader(http.StatusNotFound)

			default:
				t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupEligibilityScheduleResource{})
		res, err := wrapper.Resource()
		if err != nil {
			t.Fatalf("wrapping resource: %v", err)
		}
		meta := buildMockIGClient(t, srv, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
			"group_id":             groupID,
			"principal_id":         principalID,
			"assignment_type":      "member",
			"permanent_assignment": true,
		})
		d.SetId(oldID)

		diags := res.UpdateContext(ctx, d, meta)
		if !diags.HasError() {
			t.Fatalf("expected eligibility Update to fail when async request becomes Failed")
		}
		if got := d.Id(); got != oldID {
			t.Fatalf("expected eligibility Update to restore old schedule ID %q on Failed failure, got %q", oldID, got)
		}
	})
}

// End-to-end eligibility schedule parity tests:
// - Read retains recent (<10m) Granted request when schedule GET is 404, but drops stale (>10m) Granted.
// - Read marks status=Revoked schedule gone.
// - Delete fails closed on 400 ActiveDurationTooShort.
// - Delete waits on Granted -> Provisioned then issues adminRemove.
// - Delete cancels PendingApproval via /cancel using the request UUID.
func TestPrivilegedAccessGroupEligibilitySchedule_SafetyLifecycle(t *testing.T) {
	groupID := makeUUID(191, 1)
	principalID := makeUUID(192, 1)
	schedGUID := makeUUID(193, 1)
	fullID := fmt.Sprintf("%s_member_%s", groupID, schedGUID)
	reqID := makeUUID(194, 1)

	// 1=readRecentGranted, 2=readStaleGranted, 3=readRevoked, 4=deleteActiveDurationTooShort, 5=deleteGrantedWait, 6=deleteCancelPending
	var scenario atomic.Int32
	var grantedPolls atomic.Int32
	var revokedCalled, canceledCalled atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/eligibilitySchedules":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": []interface{}{}})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/eligibilitySchedules/"+fullID:
			if scenario.Load() == 3 {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":          fullID,
					"groupId":     groupID,
					"principalId": principalID,
					"accessId":    "member",
					"status":      "Revoked",
					"scheduleInfo": map[string]interface{}{
						"startDateTime": "2026-01-01T00:00:00Z",
						"expiration":    map[string]interface{}{"type": "noExpiration"},
					},
				})
				return
			}
			w.WriteHeader(http.StatusNotFound)

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests":
			switch scenario.Load() {
			case 1:
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value": []map[string]interface{}{
						{
							"id":               reqID,
							"action":           "adminAssign",
							"groupId":          groupID,
							"principalId":      principalID,
							"accessId":         "member",
							"targetScheduleId": fullID,
							"createdDateTime":  time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339),
							"status":           PrivilegedAccessGroupScheduleRequestStatusGranted,
							"scheduleInfo": map[string]interface{}{
								"startDateTime": time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339),
								"expiration":    map[string]interface{}{"type": "noExpiration"},
							},
						},
					},
				})
			case 2:
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value": []map[string]interface{}{
						{
							"id":               reqID,
							"action":           "adminAssign",
							"groupId":          groupID,
							"principalId":      principalID,
							"accessId":         "member",
							"targetScheduleId": fullID,
							"createdDateTime":  time.Now().UTC().Add(-30 * time.Minute).Format(time.RFC3339),
							"status":           PrivilegedAccessGroupScheduleRequestStatusGranted,
							"scheduleInfo": map[string]interface{}{
								"startDateTime": time.Now().UTC().Add(-30 * time.Minute).Format(time.RFC3339),
								"expiration":    map[string]interface{}{"type": "noExpiration"},
							},
						},
					},
				})
			case 4:
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value": []map[string]interface{}{
						{"id": reqID, "action": "adminAssign", "targetScheduleId": fullID, "createdDateTime": "2026-12-15T00:00:00Z", "status": "Provisioned"},
					},
				})
			case 5:
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value": []map[string]interface{}{
						{"id": reqID, "action": "adminAssign", "targetScheduleId": fullID, "createdDateTime": "2026-12-15T00:00:00Z", "status": "Granted"},
					},
				})
			case 6:
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value": []map[string]interface{}{
						{"id": reqID, "action": "adminAssign", "targetScheduleId": fullID, "createdDateTime": "2026-12-15T00:00:00Z", "status": "PendingApproval"},
					},
				})
			}

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests/"+reqID:
			status := "Granted"
			if grantedPolls.Add(1) >= 2 {
				status = "Provisioned"
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":               reqID,
				"targetScheduleId": fullID,
				"status":           status,
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests":
			if scenario.Load() == 4 {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"error": map[string]interface{}{"code": "ActiveDurationTooShort", "message": "too recent"},
				})
				return
			}
			revokedCalled.Store(true)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":               makeUUID(195, 1),
				"action":           "adminRemove",
				"targetScheduleId": fullID,
				"status":           "Revoked",
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests/"+reqID+"/cancel":
			canceledCalled.Store(true)
			w.WriteHeader(http.StatusNoContent)

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupEligibilityScheduleResource{})
	res, err := wrapper.Resource()
	if err != nil {
		t.Fatalf("wrapping resource: %v", err)
	}
	meta := buildMockIGClient(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	makeData := func() *schema.ResourceData {
		d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
			"group_id":             groupID,
			"principal_id":         principalID,
			"assignment_type":      "member",
			"permanent_assignment": true,
		})
		d.SetId(fullID)
		return d
	}

	// 1. Recent (<10m) Granted request with 404 schedule is retained in state.
	scenario.Store(1)
	d1 := makeData()
	if diags := res.ReadContext(ctx, d1, meta); diags.HasError() {
		t.Fatalf("Read(recent Granted) failed: %v", diags)
	}
	if d1.Id() != fullID {
		t.Fatalf("expected recent Granted request to be retained with ID %q, got %q", fullID, d1.Id())
	}

	// 2. Stale (>10m) Granted request with 404 schedule is marked gone.
	scenario.Store(2)
	meta.IdentityGovernance.EligibilityScheduleCache.InvalidateAll()
	d2 := makeData()
	if diags := res.ReadContext(ctx, d2, meta); diags.HasError() {
		t.Fatalf("Read(stale Granted) failed: %v", diags)
	}
	if d2.Id() != "" {
		t.Fatalf("expected stale Granted request to be marked gone, got ID %q", d2.Id())
	}

	// 3. Revoked schedule status is marked gone.
	scenario.Store(3)
	meta.IdentityGovernance.EligibilityScheduleCache.InvalidateAll()
	d3 := makeData()
	if diags := res.ReadContext(ctx, d3, meta); diags.HasError() {
		t.Fatalf("Read(Revoked) failed: %v", diags)
	}
	if d3.Id() != "" {
		t.Fatalf("expected Revoked eligibility schedule to be marked gone, got ID %q", d3.Id())
	}

	// 4. Delete fails closed on ActiveDurationTooShort.
	scenario.Store(4)
	if diags := res.DeleteContext(ctx, makeData(), meta); !diags.HasError() {
		t.Fatalf("expected eligibility Delete to fail on ActiveDurationTooShort")
	}

	// 5. Delete polls Granted -> Provisioned and revokes strictly.
	scenario.Store(5)
	if diags := res.DeleteContext(ctx, makeData(), meta); diags.HasError() {
		t.Fatalf("expected Granted -> Provisioned eligibility Delete to succeed: %v", diags)
	}
	if !revokedCalled.Load() {
		t.Fatalf("expected adminRemove to be called after Granted -> Provisioned")
	}

	// 6. Delete cancels PendingApproval via /cancel using request UUID.
	scenario.Store(6)
	if diags := res.DeleteContext(ctx, makeData(), meta); diags.HasError() {
		t.Fatalf("expected PendingApproval eligibility Delete to cancel cleanly: %v", diags)
	}
	if !canceledCalled.Load() {
		t.Fatalf("expected /cancel endpoint to be called for PendingApproval eligibility request")
	}
}

// Regression tests for Astra final safety audit findings C2, H3, H4, H5.
func TestPrivilegedAccessGroupSchedule_AstraAuditRegressions(t *testing.T) {
	t.Run("C2: transient 404 + Denied adminRemove must reconcile and revoke active schedule", func(t *testing.T) {
		groupID := makeUUID(201, 1)
		principalID := makeUUID(202, 1)
		schedGUID := makeUUID(203, 1)
		fullID := fmt.Sprintf("%s_member_%s", groupID, schedGUID)
		deniedRemoveID := makeUUID(204, 1)

		var getCalls atomic.Int32
		var revoked atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/"+fullID:
				n := getCalls.Add(1)
				if n == 1 || revoked.Load() {
					// Call 1: transient 404. After adminRemove: genuinely gone.
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":          fullID,
					"groupId":     groupID,
					"principalId": principalID,
					"accessId":    "member",
					"status":      "Provisioned",
					"scheduleInfo": map[string]interface{}{
						"startDateTime": "2026-01-01T00:00:00Z",
						"expiration":    map[string]interface{}{"type": "noExpiration"},
					},
				})

			case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value": []map[string]interface{}{
						{
							"id":               deniedRemoveID,
							"action":           "adminRemove",
							"targetScheduleId": fullID,
							"createdDateTime":  "2026-12-16T00:00:00Z",
							"status":           PrivilegedAccessGroupScheduleRequestStatusDenied,
						},
					},
				})

			case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules":
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"value": []interface{}{}})

			case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests":
				revoked.Store(true)
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":               makeUUID(205, 1),
					"action":           "adminRemove",
					"targetScheduleId": fullID,
					"status":           "Revoked",
				})

			default:
				t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupAssignmentScheduleResource{})
		res, err := wrapper.Resource()
		if err != nil {
			t.Fatalf("wrapping resource: %v", err)
		}
		meta := buildMockIGClient(t, srv, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
			"group_id":             groupID,
			"principal_id":         principalID,
			"assignment_type":      "member",
			"permanent_assignment": true,
		})
		d.SetId(fullID)

		if diags := res.DeleteContext(ctx, d, meta); diags.HasError() {
			t.Fatalf("Delete failed: %v", diags)
		}
		if !revoked.Load() {
			t.Fatalf("expected Delete to detect active schedule after Denied adminRemove and invoke adminRemove")
		}
	})

	t.Run("H3: eligibility Create polls request UUID when 201 omits targetScheduleId", func(t *testing.T) {
		groupID := makeUUID(206, 1)
		principalID := makeUUID(207, 1)
		schedGUID := makeUUID(208, 1)
		fullID := fmt.Sprintf("%s_member_%s", groupID, schedGUID)
		reqID := makeUUID(209, 1)

		var reqPolls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests":
				w.WriteHeader(http.StatusCreated)
				// Omit targetScheduleId on initial 201 response.
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":     reqID,
					"action": "adminAssign",
					"status": PrivilegedAccessGroupScheduleRequestStatusPendingScheduleCreation,
				})

			case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests/"+reqID:
				if reqPolls.Add(1) == 1 {
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"id":     reqID,
						"action": "adminAssign",
						"status": PrivilegedAccessGroupScheduleRequestStatusPendingScheduleCreation,
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":               reqID,
					"action":           "adminAssign",
					"targetScheduleId": fullID,
					"status":           PrivilegedAccessGroupScheduleRequestStatusProvisioned,
				})

			case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/eligibilitySchedules/"+fullID:
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":          fullID,
					"groupId":     groupID,
					"principalId": principalID,
					"accessId":    "member",
					"status":      "Provisioned",
					"scheduleInfo": map[string]interface{}{
						"startDateTime": "2026-12-16T00:00:00Z",
						"expiration":    map[string]interface{}{"type": "noExpiration"},
					},
				})

			default:
				t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupEligibilityScheduleResource{})
		res, err := wrapper.Resource()
		if err != nil {
			t.Fatalf("wrapping resource: %v", err)
		}
		meta := buildMockIGClient(t, srv, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
			"group_id":             groupID,
			"principal_id":         principalID,
			"assignment_type":      "member",
			"permanent_assignment": true,
		})
		if diags := res.CreateContext(ctx, d, meta); diags.HasError() {
			t.Fatalf("Create failed when targetScheduleId arrived via request poll: %v", diags)
		}
		if d.Id() != fullID {
			t.Fatalf("expected resolved schedule ID %q, got %q", fullID, d.Id())
		}
	})

	t.Run("H4: partial schedule listing skips cache and incomplete direct GET fails without clearing identity", func(t *testing.T) {
		groupID := makeUUID(210, 1)
		principalID := makeUUID(211, 1)
		schedGUID := makeUUID(212, 1)
		fullID := fmt.Sprintf("%s_member_%s", groupID, schedGUID)

		var directGetCalls atomic.Int32
		var directIncomplete atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules":
				// Incomplete projected item missing principalId/groupId/accessId/scheduleInfo.
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"value": []map[string]interface{}{
						{"id": fullID, "status": "Provisioned"},
					},
				})

			case r.Method == http.MethodGet && r.URL.Path == "/v1.0/identityGovernance/privilegedAccess/group/assignmentSchedules/"+fullID:
				directGetCalls.Add(1)
				if directIncomplete.Load() {
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"id":     fullID,
						"status": "Provisioned",
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":          fullID,
					"groupId":     groupID,
					"principalId": principalID,
					"accessId":    "member",
					"status":      "Provisioned",
					"scheduleInfo": map[string]interface{}{
						"startDateTime": "2026-12-16T00:00:00Z",
						"expiration":    map[string]interface{}{"type": "noExpiration"},
					},
				})

			default:
				t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		wrapper := sdk.NewResourceWrapper(PrivilegedAccessGroupAssignmentScheduleResource{})
		res, err := wrapper.Resource()
		if err != nil {
			t.Fatalf("wrapping resource: %v", err)
		}
		meta := buildMockIGClient(t, srv, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		// 1. Partial list item is ignored by cache and resolved cleanly via direct GET.
		d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
			"group_id":             groupID,
			"principal_id":         principalID,
			"assignment_type":      "member",
			"permanent_assignment": true,
		})
		d.SetId(fullID)
		if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
			t.Fatalf("Read with direct fallback failed: %v", diags)
		}
		if directGetCalls.Load() != 1 {
			t.Fatalf("expected direct GET fallback for incomplete cached item, got %d calls", directGetCalls.Load())
		}
		if d.Get("principal_id").(string) != principalID {
			t.Fatalf("expected principal_id %q preserved, got %q", principalID, d.Get("principal_id"))
		}

		// 2. If direct GET also returns an incomplete model, Read must fail instead of wiping principal_id.
		directIncomplete.Store(true)
		meta.IdentityGovernance.AssignmentScheduleCache.InvalidateAll()
		d2 := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{
			"group_id":             groupID,
			"principal_id":         principalID,
			"assignment_type":      "member",
			"permanent_assignment": true,
		})
		d2.SetId(fullID)
		if diags := res.ReadContext(ctx, d2, meta); !diags.HasError() {
			t.Fatalf("expected Read to fail when direct GET returns incomplete schedule model")
		}
		if d2.Get("principal_id").(string) != principalID {
			t.Fatalf("incomplete direct GET must not clear principal_id in state; got %q", d2.Get("principal_id"))
		}
	})

	t.Run("H5: scheduleMatchesModel rejects PendingProvisioning status and 5-minute duration mismatch", func(t *testing.T) {
		groupID := makeUUID(213, 1)
		principalID := makeUUID(214, 1)
		model := PrivilegedAccessGroupScheduleModel{
			GroupId:        groupID,
			PrincipalId:    principalID,
			AssignmentType: "member",
			Duration:       "PT55M",
		}
		exact55m := &stable.RequestSchedule{
			StartDateTime: nullable.Value("2026-12-16T10:00:00Z"),
			Expiration: &stable.ExpirationPattern{
				Type:        pointer.To(stable.ExpirationPatternType_AfterDateTime),
				EndDateTime: nullable.Value("2026-12-16T10:55:20Z"), // 20s rounding OK
			},
		}
		wrong60m := &stable.RequestSchedule{
			StartDateTime: nullable.Value("2026-12-16T10:00:00Z"),
			Expiration: &stable.ExpirationPattern{
				Type:        pointer.To(stable.ExpirationPatternType_AfterDateTime),
				EndDateTime: nullable.Value("2026-12-16T11:00:00Z"), // 5m longer than PT55M
			},
		}

		if scheduleMatchesModel(exact55m, groupID, principalID, "member", PrivilegedAccessGroupScheduleRequestStatusPendingProvisioning, model, false, false) {
			t.Fatalf("scheduleMatchesModel must reject PendingProvisioning status")
		}
		if scheduleMatchesModel(wrong60m, groupID, principalID, "member", "Provisioned", model, false, false) {
			t.Fatalf("scheduleMatchesModel must reject 60m span when PT55M was requested")
		}
		if !scheduleMatchesModel(exact55m, groupID, principalID, "member", "Provisioned", model, false, false) {
			t.Fatalf("scheduleMatchesModel should accept Provisioned schedule within 1m rounding")
		}
	})
}
