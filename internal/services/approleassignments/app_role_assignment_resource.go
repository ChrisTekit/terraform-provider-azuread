// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package approleassignments

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/hashicorp/go-azure-helpers/lang/pointer"
	"github.com/hashicorp/go-azure-helpers/lang/response"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/stable"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/serviceprincipals/stable/approleassignedto"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/serviceprincipals/stable/serviceprincipal"
	sdkclient "github.com/hashicorp/go-azure-sdk/sdk/client"
	"github.com/hashicorp/go-azure-sdk/sdk/nullable"
	"github.com/hashicorp/go-azure-sdk/sdk/odata"
	"github.com/hashicorp/terraform-provider-azuread/internal/clients"
	"github.com/hashicorp/terraform-provider-azuread/internal/common"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/consistency"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/tf"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/tf/pluginsdk"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/tf/validation"
	"github.com/hashicorp/terraform-provider-azuread/internal/services/approleassignments/migrations"
)

const (
	appRoleAssignedToPageSize = int64(999)
	appRoleAssignedToMaxPages = 2
)

func appRoleAssignmentResource() *pluginsdk.Resource {
	return &pluginsdk.Resource{
		CreateContext: appRoleAssignmentResourceCreate,
		ReadContext:   appRoleAssignmentResourceRead,
		DeleteContext: appRoleAssignmentResourceDelete,

		Timeouts: &pluginsdk.ResourceTimeout{
			Create: pluginsdk.DefaultTimeout(5 * time.Minute),
			Read:   pluginsdk.DefaultTimeout(5 * time.Minute),
			Delete: pluginsdk.DefaultTimeout(5 * time.Minute),
		},

		Importer: pluginsdk.ImporterValidatingResourceId(func(id string) error {
			if _, errs := stable.ValidateServicePrincipalIdAppRoleAssignedToID(id, "id"); len(errs) > 0 {
				var out strings.Builder
				for _, err := range errs {
					out.WriteString(err.Error())
				}
				return errors.New(out.String())
			}
			return nil
		}),

		SchemaVersion: 1,
		StateUpgraders: []pluginsdk.StateUpgrader{
			{
				Type:    migrations.ResourceAppRoleAssignmentInstanceResourceV0().CoreConfigSchema().ImpliedType(),
				Upgrade: migrations.ResourceAppRoleAssignmentInstanceStateUpgradeV0,
				Version: 0,
			},
		},

		Schema: map[string]*pluginsdk.Schema{
			"app_role_id": {
				Description:  "The ID of the app role to be assigned",
				Type:         pluginsdk.TypeString,
				Required:     true,
				ForceNew:     true,
				ValidateFunc: validation.IsUUID,
			},

			"principal_object_id": {
				Description:  "The object ID of the user, group or service principal to be assigned this app role",
				Type:         pluginsdk.TypeString,
				Required:     true,
				ForceNew:     true,
				ValidateFunc: validation.IsUUID,
			},

			"resource_object_id": {
				Description:  "The object ID of the service principal representing the resource",
				Type:         pluginsdk.TypeString,
				Required:     true,
				ForceNew:     true,
				ValidateFunc: validation.IsUUID,
			},

			"principal_display_name": {
				Description: "The display name of the principal to which the app role is assigned",
				Type:        pluginsdk.TypeString,
				Computed:    true,
			},

			"principal_type": {
				Description: "The object type of the principal to which the app role is assigned",
				Type:        pluginsdk.TypeString,
				Computed:    true,
			},

			"resource_display_name": {
				Description: "The display name of the application representing the resource",
				Type:        pluginsdk.TypeString,
				Computed:    true,
			},
		},
	}
}

func appRoleAssignmentResourceCreate(ctx context.Context, d *pluginsdk.ResourceData, meta interface{}) pluginsdk.Diagnostics {
	client := meta.(*clients.Client).AppRoleAssignments.AppRoleAssignedToClient
	servicePrincipalClient := meta.(*clients.Client).AppRoleAssignments.ServicePrincipalClient
	cache := meta.(*clients.Client).AppRoleAssignments.AppRoleAssignmentCache

	appRoleId := d.Get("app_role_id").(string)
	principalId := d.Get("principal_object_id").(string)
	resourceId := d.Get("resource_object_id").(string)

	cache.Invalidate(resourceId)
	defer cache.Invalidate(resourceId)

	spOpts := serviceprincipal.GetServicePrincipalOperationOptions{
		Select: &[]string{"id"},
	}
	if resp, err := servicePrincipalClient.GetServicePrincipal(ctx, stable.NewServicePrincipalID(resourceId), spOpts); err != nil {
		if response.WasNotFound(resp.HttpResponse) {
			return tf.ErrorDiagPathF(err, "principal_object_id", "Service principal not found for resource (Object ID: %q)", resourceId)
		}
		return tf.ErrorDiagF(err, "Could not retrieve service principal for resource (Object ID: %q)", resourceId)
	}

	properties := stable.AppRoleAssignment{
		AppRoleId:   pointer.To(appRoleId),
		PrincipalId: nullable.Value(principalId),
		ResourceId:  nullable.Value(resourceId),
	}

	options := approleassignedto.CreateAppRoleAssignedToOperationOptions{
		RetryFunc: func(resp *http.Response, o *odata.OData) (bool, error) {
			if response.WasNotFound(resp) {
				return true, nil
			} else if response.WasBadRequest(resp) && o != nil && o.Error != nil {
				return o.Error.Match("Not a valid reference update"), nil
			}
			return false, nil
		},
	}

	resp, err := client.CreateAppRoleAssignedTo(ctx, stable.NewServicePrincipalID(resourceId), properties, options)
	if err != nil {
		return tf.ErrorDiagF(err, "Could not create app role assignment")
	}

	appRoleAssignment := resp.Model
	if appRoleAssignment == nil {
		return tf.ErrorDiagF(errors.New("model was nil"), "Could not create app role assignment")
	}

	if appRoleAssignment.Id == nil || *appRoleAssignment.Id == "" {
		return tf.ErrorDiagF(errors.New("the ID returned for app role assignment is nil"), "Bad API response")
	}

	if appRoleAssignment.ResourceId.IsNull() || appRoleAssignment.ResourceId.GetOrZero() == "" {
		return tf.ErrorDiagF(errors.New("resource ID returned for app role assignment is nil"), "Bad API response")
	}

	id := stable.NewServicePrincipalIdAppRoleAssignedToID(appRoleAssignment.ResourceId.GetOrZero(), pointer.From(appRoleAssignment.Id))
	d.SetId(id.ID())
	cache.Invalidate(resourceId)

	// Reuse the POST response directly only when all state fields are non-null/non-empty
	// (Graph may return JSON null for display names immediately on POST while populating them shortly after).
	if appRoleAssignmentModelComplete(appRoleAssignment) &&
		!appRoleAssignment.PrincipalDisplayName.IsNull() && appRoleAssignment.PrincipalDisplayName.GetOrZero() != "" &&
		!appRoleAssignment.PrincipalType.IsNull() && appRoleAssignment.PrincipalType.GetOrZero() != "" &&
		!appRoleAssignment.ResourceDisplayName.IsNull() && appRoleAssignment.ResourceDisplayName.GetOrZero() != "" {
		setAppRoleAssignmentState(d, appRoleAssignment)
		return nil
	}

	// Otherwise wait for the created assignment to become readable without ever
	// clearing the newly created d.Id() on transient replication 404s.
	var verified *stable.AppRoleAssignment
	if err := consistency.WaitUntil(ctx, 500*time.Millisecond, 5*time.Second, func(ctx context.Context) (*bool, error) {
		getResp, getErr := client.GetAppRoleAssignedTo(ctx, id, approleassignedto.DefaultGetAppRoleAssignedToOperationOptions())
		if getErr != nil {
			if response.WasNotFound(getResp.HttpResponse) {
				return pointer.To(false), nil
			}
			return nil, getErr
		}
		if !appRoleAssignmentModelComplete(getResp.Model) {
			return pointer.To(false), nil
		}
		verified = getResp.Model
		return pointer.To(true), nil
	}); err != nil {
		return tf.ErrorDiagF(err, "Waiting for newly created %s to become readable", id)
	}

	setAppRoleAssignmentState(d, verified)
	return nil
}

func appRoleAssignmentModelComplete(a *stable.AppRoleAssignment) bool {
	return a != nil &&
		a.AppRoleId != nil && *a.AppRoleId != "" &&
		a.PrincipalId.GetOrZero() != "" &&
		a.ResourceId.GetOrZero() != ""
}

func appRoleAssignmentResourceRead(ctx context.Context, d *pluginsdk.ResourceData, meta interface{}) pluginsdk.Diagnostics {
	arClient := meta.(*clients.Client).AppRoleAssignments
	client := arClient.AppRoleAssignedToClient
	cache := arClient.AppRoleAssignmentCache

	id, err := stable.ParseServicePrincipalIdAppRoleAssignedToID(d.Id())
	if err != nil {
		return tf.ErrorDiagPathF(err, "id", "Parsing App Role Assignment ID")
	}

	if cache != nil {
		if cached, ok, cacheErr := cache.Get(ctx, id.ServicePrincipalId, id.AppRoleAssignmentId, func(ctx context.Context) (map[string]stable.AppRoleAssignment, error) {
			return listAppRoleAssignedToBounded(ctx, client, &arClient.DisableListTop, stable.NewServicePrincipalID(id.ServicePrincipalId), appRoleAssignedToMaxPages)
		}); cacheErr == nil && ok && appRoleAssignmentModelComplete(&cached) {
			setAppRoleAssignmentState(d, &cached)
			return nil
		}
	}

	// Fall back on cache miss, incomplete cached item, truncated mega-collection, or listing error.
	// Unexpected absence is always confirmed directly before removing from state.
	return appRoleAssignmentResourceReadDirect(ctx, d, meta, *id)
}

func appRoleAssignmentResourceReadDirect(ctx context.Context, d *pluginsdk.ResourceData, meta interface{}, id stable.ServicePrincipalIdAppRoleAssignedToId) pluginsdk.Diagnostics {
	client := meta.(*clients.Client).AppRoleAssignments.AppRoleAssignedToClient

	resp, err := client.GetAppRoleAssignedTo(ctx, id, approleassignedto.DefaultGetAppRoleAssignedToOperationOptions())
	if err != nil {
		if response.WasNotFound(resp.HttpResponse) {
			log.Printf("[DEBUG] %s was not found - removing from state!", id)
			d.SetId("")
			return nil
		}
		return tf.ErrorDiagF(err, "retrieving %s", id)
	}

	appRoleAssignment := resp.Model
	if appRoleAssignment == nil {
		return tf.ErrorDiagF(errors.New("model was nil"), "retrieving %s", id)
	}

	setAppRoleAssignmentState(d, appRoleAssignment)
	return nil
}

func setAppRoleAssignmentState(d *pluginsdk.ResourceData, appRoleAssignment *stable.AppRoleAssignment) {
	tf.Set(d, "app_role_id", appRoleAssignment.AppRoleId)
	tf.Set(d, "principal_display_name", appRoleAssignment.PrincipalDisplayName.GetOrZero())
	tf.Set(d, "principal_object_id", appRoleAssignment.PrincipalId.GetOrZero())
	tf.Set(d, "principal_type", appRoleAssignment.PrincipalType.GetOrZero())
	tf.Set(d, "resource_display_name", appRoleAssignment.ResourceDisplayName.GetOrZero())
	tf.Set(d, "resource_object_id", appRoleAssignment.ResourceId.GetOrZero())
}

func listAppRoleAssignedToBounded(ctx context.Context, client *approleassignedto.AppRoleAssignedToClient, disableTop interface{ Load() bool; Store(bool) }, spID stable.ServicePrincipalId, maxPages int) (map[string]stable.AppRoleAssignment, error) {
	run := func(useTop bool) (*sdkclient.Response, error) {
		options := approleassignedto.ListAppRoleAssignedTosOperationOptions{
			Select: &[]string{
				"id",
				"appRoleId",
				"principalDisplayName",
				"principalId",
				"principalType",
				"resourceDisplayName",
				"resourceId",
			},
		}
		if useTop {
			options.Top = pointer.To(appRoleAssignedToPageSize)
		}
		opts := sdkclient.RequestOptions{
			ContentType:         "application/json; charset=utf-8",
			ExpectedStatusCodes: []int{http.StatusOK},
			HttpMethod:          http.MethodGet,
			OptionsObject:       options,
			Pager:               common.NewBoundedODataNextLinkPager(maxPages),
			Path:                fmt.Sprintf("%s/appRoleAssignedTo", spID.ID()),
		}
		req, err := client.Client.NewRequest(ctx, opts)
		if err != nil {
			return nil, err
		}
		return req.ExecutePaged(ctx)
	}

	useTop := disableTop == nil || !disableTop.Load()
	resp, err := run(useTop)
	if err != nil && useTop && resp != nil && response.WasBadRequest(resp.Response) {
		retryResp, retryErr := run(false)
		if retryErr == nil {
			// Only disable $top permanently once removing $top proves the 400 was $top-specific.
			if disableTop != nil {
				disableTop.Store(true)
			}
			resp, err = retryResp, nil
		} else {
			resp, err = retryResp, retryErr
		}
	}
	if err != nil {
		return nil, err
	}
	var values struct {
		Values *[]stable.AppRoleAssignment `json:"value"`
	}
	if err := resp.Unmarshal(&values); err != nil {
		return nil, err
	}
	out := make(map[string]stable.AppRoleAssignment)
	if values.Values != nil {
		for _, item := range *values.Values {
			if id := pointer.From(item.Id); id != "" && appRoleAssignmentModelComplete(&item) {
				out[id] = item
			}
		}
	}
	return out, nil
}

func appRoleAssignmentResourceDelete(ctx context.Context, d *pluginsdk.ResourceData, meta interface{}) pluginsdk.Diagnostics {
	client := meta.(*clients.Client).AppRoleAssignments.AppRoleAssignedToClient
	cache := meta.(*clients.Client).AppRoleAssignments.AppRoleAssignmentCache

	id, err := stable.ParseServicePrincipalIdAppRoleAssignedToID(d.Id())
	if err != nil {
		return tf.ErrorDiagPathF(err, "id", "Parsing App Role Assignment ID")
	}

	cache.Invalidate(id.ServicePrincipalId)
	defer cache.Invalidate(id.ServicePrincipalId)

	if _, err = client.DeleteAppRoleAssignedTo(ctx, *id, approleassignedto.DefaultDeleteAppRoleAssignedToOperationOptions()); err != nil {
		return tf.ErrorDiagPathF(err, "id", "Deleting %s: %v", id, err)
	}

	return nil
}
