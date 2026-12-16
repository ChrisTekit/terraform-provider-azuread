// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package directoryroles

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
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/rolemanagement/stable/directoryroleassignment"
	sdkclient "github.com/hashicorp/go-azure-sdk/sdk/client"
	"github.com/hashicorp/go-azure-sdk/sdk/nullable"
	"github.com/hashicorp/terraform-provider-azuread/internal/clients"
	"github.com/hashicorp/terraform-provider-azuread/internal/common"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/consistency"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/tf"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/tf/pluginsdk"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/tf/validation"
	"github.com/hashicorp/terraform-provider-azuread/internal/services/directoryroles/migrations"
)

const (
	directoryRoleAssignmentCacheScope = "tenant"
	directoryRoleAssignmentMaxPages   = 3
)

func directoryRoleAssignmentResource() *pluginsdk.Resource {
	return &pluginsdk.Resource{
		CreateContext: directoryRoleAssignmentResourceCreate,
		ReadContext:   directoryRoleAssignmentResourceRead,
		DeleteContext: directoryRoleAssignmentResourceDelete,

		Timeouts: &pluginsdk.ResourceTimeout{
			Create: pluginsdk.DefaultTimeout(5 * time.Minute),
			Read:   pluginsdk.DefaultTimeout(5 * time.Minute),
			Delete: pluginsdk.DefaultTimeout(5 * time.Minute),
		},

		Importer: pluginsdk.ImporterValidatingResourceId(func(id string) error {
			if _, errs := stable.ValidateRoleManagementDirectoryRoleAssignmentID(id, "id"); len(errs) > 0 {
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
				Type:    migrations.ResourceDirectoryRoleAssignmentInstanceResourceV0().CoreConfigSchema().ImpliedType(),
				Upgrade: migrations.ResourceDirectoryRoleAssignmentInstanceStateUpgradeV0,
				Version: 0,
			},
		},

		Schema: map[string]*pluginsdk.Schema{
			"role_id": {
				Description:  "The object ID of the directory role for this assignment",
				Type:         pluginsdk.TypeString,
				Required:     true,
				ForceNew:     true,
				ValidateFunc: validation.IsUUID,
			},

			"principal_object_id": {
				Description:  "The object ID of the member principal",
				Type:         pluginsdk.TypeString,
				Required:     true,
				ForceNew:     true,
				ValidateFunc: validation.IsUUID,
			},

			"app_scope_id": {
				Description:   "Identifier of the app-specific scope when the assignment scope is app-specific",
				Type:          pluginsdk.TypeString,
				Optional:      true,
				Computed:      true,
				ForceNew:      true,
				ConflictsWith: []string{"directory_scope_id"},
				ValidateFunc:  validation.StringIsNotEmpty,
			},

			"directory_scope_id": {
				Description:   "Identifier of the directory object representing the scope of the assignment",
				Type:          pluginsdk.TypeString,
				Optional:      true,
				Computed:      true,
				ForceNew:      true,
				ConflictsWith: []string{"app_scope_id"},
				ValidateFunc:  validation.StringIsNotEmpty,
			},
		},
	}
}

func directoryRoleAssignmentResourceCreate(ctx context.Context, d *pluginsdk.ResourceData, meta interface{}) pluginsdk.Diagnostics {
	client := meta.(*clients.Client).DirectoryRoles.DirectoryRoleAssignmentClient
	cache := meta.(*clients.Client).DirectoryRoles.DirectoryRoleAssignmentCache

	roleId := d.Get("role_id").(string)
	principalId := d.Get("principal_object_id").(string)

	cache.Invalidate(directoryRoleAssignmentCacheScope)
	defer cache.Invalidate(directoryRoleAssignmentCacheScope)

	properties := stable.UnifiedRoleAssignment{
		PrincipalId:      nullable.Value(principalId),
		RoleDefinitionId: nullable.Value(roleId),
	}

	appScopeId := d.Get("app_scope_id").(string)
	directoryScopeId := d.Get("directory_scope_id").(string)

	switch {
	case appScopeId != "":
		properties.AppScopeId = nullable.Value(appScopeId)
	case directoryScopeId != "":
		properties.DirectoryScopeId = nullable.Value(directoryScopeId)
	default:
		properties.DirectoryScopeId = nullable.Value("/")
	}

	resp, err := client.CreateDirectoryRoleAssignment(ctx, properties, directoryroleassignment.DefaultCreateDirectoryRoleAssignmentOperationOptions())
	if err != nil {
		return tf.ErrorDiagF(err, "Assigning directory role %q to directory principal %q: %v", roleId, principalId, err)
	}

	assignment := resp.Model
	if assignment == nil || assignment.Id == nil {
		return tf.ErrorDiagF(errors.New("returned role assignment ID was nil"), "API Error")
	}

	id := stable.NewRoleManagementDirectoryRoleAssignmentID(*assignment.Id)
	d.SetId(id.ID())
	cache.Invalidate(directoryRoleAssignmentCacheScope)

	// Verify the role assignment is consistently readable (2 consecutive matches)
	// with matching principal, role, and scope before reusing the verified model directly.
	wantAppScope := appScopeId
	wantDirScope := directoryScopeId
	if wantAppScope == "" && wantDirScope == "" {
		wantDirScope = "/"
	}
	var verified *stable.UnifiedRoleAssignment
	if err := consistency.WaitUntilConsecutive(ctx, 500*time.Millisecond, 5*time.Second, 2, func(ctx context.Context) (*bool, error) {
		getResp, getErr := client.GetDirectoryRoleAssignment(ctx, id, directoryroleassignment.DefaultGetDirectoryRoleAssignmentOperationOptions())
		if getErr != nil {
			if response.WasNotFound(getResp.HttpResponse) {
				return pointer.To(false), nil
			}
			return nil, fmt.Errorf("retrieving role assignment: %v", getErr)
		}
		if !directoryRoleAssignmentModelComplete(getResp.Model) ||
			!strings.EqualFold(getResp.Model.PrincipalId.GetOrZero(), principalId) ||
			!strings.EqualFold(getResp.Model.RoleDefinitionId.GetOrZero(), roleId) {
			return pointer.To(false), nil
		}
		if wantAppScope != "" {
			if !strings.EqualFold(getResp.Model.AppScopeId.GetOrZero(), wantAppScope) {
				return pointer.To(false), nil
			}
		} else {
			gotDirScope := getResp.Model.DirectoryScopeId.GetOrZero()
			if gotDirScope == "" {
				gotDirScope = "/"
			}
			if !strings.EqualFold(gotDirScope, wantDirScope) {
				return pointer.To(false), nil
			}
		}
		verified = getResp.Model
		return pointer.To(true), nil
	}); err != nil {
		return tf.ErrorDiagF(err, "Waiting for role assignment for %q to reflect in directory role %q", principalId, roleId)
	}

	setDirectoryRoleAssignmentState(d, verified)
	return nil
}

func directoryRoleAssignmentModelComplete(a *stable.UnifiedRoleAssignment) bool {
	return a != nil &&
		a.PrincipalId.GetOrZero() != "" &&
		a.RoleDefinitionId.GetOrZero() != ""
}

func directoryRoleAssignmentResourceRead(ctx context.Context, d *pluginsdk.ResourceData, meta interface{}) pluginsdk.Diagnostics {
	client := meta.(*clients.Client).DirectoryRoles.DirectoryRoleAssignmentClient
	cache := meta.(*clients.Client).DirectoryRoles.DirectoryRoleAssignmentCache

	id, err := stable.ParseRoleManagementDirectoryRoleAssignmentID(d.Id())
	if err != nil {
		return tf.ErrorDiagPathF(err, "id", "Parsing ID")
	}

	if cache != nil {
		if cached, ok, cacheErr := cache.Get(ctx, directoryRoleAssignmentCacheScope, id.UnifiedRoleAssignmentId, func(ctx context.Context) (map[string]stable.UnifiedRoleAssignment, error) {
			return listDirectoryRoleAssignmentsBounded(ctx, client, directoryRoleAssignmentMaxPages)
		}); cacheErr == nil && ok && directoryRoleAssignmentModelComplete(&cached) {
			setDirectoryRoleAssignmentState(d, &cached)
			return nil
		}
	}

	// Fall back on cache miss, truncated collection, or listing error.
	// Unexpected absence is always confirmed directly before removing from state.
	resp, err := client.GetDirectoryRoleAssignment(ctx, *id, directoryroleassignment.DefaultGetDirectoryRoleAssignmentOperationOptions())
	if err != nil {
		if response.WasNotFound(resp.HttpResponse) {
			log.Printf("[DEBUG] %s was not found - removing from state", id)
			d.SetId("")
			return nil
		}
		return tf.ErrorDiagF(err, "Retrieving %s", id)
	}

	assignment := resp.Model
	if assignment == nil {
		return tf.ErrorDiagF(errors.New("model was nil"), "API Error")
	}

	setDirectoryRoleAssignmentState(d, assignment)
	return nil
}

func setDirectoryRoleAssignmentState(d *pluginsdk.ResourceData, assignment *stable.UnifiedRoleAssignment) {
	tf.Set(d, "app_scope_id", assignment.AppScopeId.GetOrZero())
	tf.Set(d, "directory_scope_id", assignment.DirectoryScopeId.GetOrZero())
	tf.Set(d, "principal_object_id", assignment.PrincipalId.GetOrZero())
	tf.Set(d, "role_id", assignment.RoleDefinitionId.GetOrZero())
}

func listDirectoryRoleAssignmentsBounded(ctx context.Context, client *directoryroleassignment.DirectoryRoleAssignmentClient, maxPages int) (map[string]stable.UnifiedRoleAssignment, error) {
	options := directoryroleassignment.ListDirectoryRoleAssignmentsOperationOptions{
		Select: &[]string{
			"id",
			"appScopeId",
			"directoryScopeId",
			"principalId",
			"roleDefinitionId",
		},
	}
	opts := sdkclient.RequestOptions{
		ContentType:         "application/json; charset=utf-8",
		ExpectedStatusCodes: []int{http.StatusOK},
		HttpMethod:          http.MethodGet,
		OptionsObject:       options,
		Pager:               common.NewBoundedODataNextLinkPager(maxPages),
		Path:                "/roleManagement/directory/roleAssignments",
	}
	req, err := client.Client.NewRequest(ctx, opts)
	if err != nil {
		return nil, err
	}
	resp, err := req.ExecutePaged(ctx)
	if err != nil {
		return nil, err
	}
	var values struct {
		Values *[]stable.UnifiedRoleAssignment `json:"value"`
	}
	if err := resp.Unmarshal(&values); err != nil {
		return nil, err
	}
	out := make(map[string]stable.UnifiedRoleAssignment)
	if values.Values != nil {
		for _, item := range *values.Values {
			if id := pointer.From(item.Id); id != "" && directoryRoleAssignmentModelComplete(&item) {
				out[id] = item
			}
		}
	}
	return out, nil
}

func directoryRoleAssignmentResourceDelete(ctx context.Context, d *pluginsdk.ResourceData, meta interface{}) pluginsdk.Diagnostics {
	client := meta.(*clients.Client).DirectoryRoles.DirectoryRoleAssignmentClient
	cache := meta.(*clients.Client).DirectoryRoles.DirectoryRoleAssignmentCache

	id, err := stable.ParseRoleManagementDirectoryRoleAssignmentID(d.Id())
	if err != nil {
		return tf.ErrorDiagPathF(err, "id", "Parsing ID")
	}

	cache.Invalidate(directoryRoleAssignmentCacheScope)
	defer cache.Invalidate(directoryRoleAssignmentCacheScope)

	if _, err := client.DeleteDirectoryRoleAssignment(ctx, *id, directoryroleassignment.DefaultDeleteDirectoryRoleAssignmentOperationOptions()); err != nil {
		return tf.ErrorDiagF(err, "Deleting %s", id)
	}

	return nil
}
