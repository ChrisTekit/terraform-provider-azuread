// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package applications

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-azure-sdk/sdk/environments"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-provider-azuread/internal/clients"
	"github.com/hashicorp/terraform-provider-azuread/internal/common"
	appclient "github.com/hashicorp/terraform-provider-azuread/internal/services/applications/client"
)

func TestApplicationResource_ParallelBetaAndSelectTopOwnersRead(t *testing.T) {
	appObjID := "11111111-1111-1111-1111-111111111111"
	clientID := "22222222-2222-2222-2222-222222222222"
	ownerID := "33333333-3333-3333-3333-333333333333"

	var v1Calls, betaCalls, ownersCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/applications/"+appObjID:
			v1Calls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":          appObjID,
				"appId":       clientID,
				"displayName": "Test App",
			})

		case r.Method == http.MethodGet && r.URL.Path == "/beta/applications/"+appObjID:
			betaCalls.Add(1)
			if got := r.URL.Query().Get("$select"); got != "oauth2RequirePostResponse" {
				t.Errorf("beta app expected $select=oauth2RequirePostResponse, got %q", got)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":                        appObjID,
				"oauth2RequirePostResponse": true,
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/applications/"+appObjID+"/owners":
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

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	opts := &common.ClientOptions{
		Environment: environments.Environment{
			MicrosoftGraph: environments.NewApiEndpoint("MicrosoftGraph", srv.URL, nil),
		},
		TenantID: "00000000-0000-0000-0000-000000000001",
		Transport: common.NewThrottlingTransport(srv.Client().Transport, common.ThrottlingTransportOptions{
			MaxConcurrency: 10,
			MinConcurrency: 1,
		}),
	}
	ac, err := appclient.NewClient(opts)
	if err != nil {
		t.Fatalf("building applications client: %v", err)
	}
	meta := &clients.Client{TenantID: opts.TenantID, Applications: ac}

	res := applicationResource()
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]interface{}{})
	d.SetId("/applications/" + appObjID)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if diags := res.ReadContext(ctx, d, meta); diags.HasError() {
		t.Fatalf("Read failed: %v", diags)
	}
	if v1Calls.Load() != 1 || betaCalls.Load() != 1 || ownersCalls.Load() != 1 {
		t.Fatalf("expected 1/1/1 calls for v1/beta/owners, got %d/%d/%d", v1Calls.Load(), betaCalls.Load(), ownersCalls.Load())
	}
	if got := d.Get("oauth2_post_response_required").(bool); !got {
		t.Fatalf("oauth2_post_response_required = %v, want true", got)
	}
	if owners := d.Get("owners").(*schema.Set).List(); len(owners) != 1 || owners[0] != ownerID {
		t.Fatalf("unexpected owners: %v", owners)
	}
}
