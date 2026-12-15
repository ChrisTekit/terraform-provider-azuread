// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package policies

import (
	"context"
	"fmt"

	"github.com/hashicorp/go-azure-helpers/lang/pointer"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/stable"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/tf/pluginsdk"
	"github.com/hashicorp/terraform-provider-azuread/internal/helpers/tf/validation"
	"github.com/hashicorp/terraform-provider-azuread/internal/sdk"
)

var _ sdk.DataSource = GroupRoleManagementPolicyDataSource{}

type GroupRoleManagementPolicyDataSourceModel struct {
	Description string `tfschema:"description"`
	DisplayName string `tfschema:"display_name"`
	GroupId     string `tfschema:"group_id"`
	RoleId      string `tfschema:"role_id"`
}

type GroupRoleManagementPolicyDataSource struct{}

func (r GroupRoleManagementPolicyDataSource) Arguments() map[string]*schema.Schema {
	return map[string]*schema.Schema{
		"group_id": {
			Description:  "ID of the group to which this policy is assigned",
			Type:         pluginsdk.TypeString,
			Required:     true,
			ValidateFunc: validation.IsUUID,
		},

		"role_id": {
			Description:  "The ID of the role of this policy to the group",
			Type:         pluginsdk.TypeString,
			Required:     true,
			ValidateFunc: validation.StringInSlice(possibleValuesForRoleDefinitionId, false),
		},
	}
}

func (r GroupRoleManagementPolicyDataSource) Attributes() map[string]*schema.Schema {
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

func (r GroupRoleManagementPolicyDataSource) ModelObject() interface{} {
	return &GroupRoleManagementPolicyDataSourceModel{}
}

func (r GroupRoleManagementPolicyDataSource) Read() sdk.ResourceFunc {
	return sdk.ResourceFunc{
		Func: func(ctx context.Context, metadata sdk.ResourceMetaData) error {
			var model GroupRoleManagementPolicyDataSourceModel
			if err := metadata.Decode(&model); err != nil {
				return fmt.Errorf("decoding: %+v", err)
			}

			resolved, exists, err := fetchExpandedGroupPolicyCached(ctx, metadata, model.GroupId, model.RoleId)
			if err != nil {
				return fmt.Errorf("determining Policy ID: %v", err)
			}
			if !exists {
				resolved, err = waitForExpandedGroupPolicy(ctx, metadata, model.GroupId, model.RoleId, nil)
				if err != nil {
					return fmt.Errorf("determining Policy ID: %v", err)
				}
			}

			id := stable.NewPolicyRoleManagementPolicyID(resolved.PolicyID.ID())

			state := GroupRoleManagementPolicyDataSourceModel{
				Description: pointer.From(resolved.Policy.Description),
				DisplayName: pointer.From(resolved.Policy.DisplayName),
				GroupId:     resolved.Policy.ScopeId,
				RoleId:      resolved.Assignment.RoleDefinitionId.GetOrZero(),
			}

			metadata.ResourceData.SetId(id.ID())
			return metadata.Encode(&state)
		},
	}
}

func (r GroupRoleManagementPolicyDataSource) ResourceType() string {
	return "azuread_group_role_management_policy"
}
