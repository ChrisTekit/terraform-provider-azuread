// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"sync/atomic"

	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/stable"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/serviceprincipals/stable/approleassignedto"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/serviceprincipals/stable/serviceprincipal"
	"github.com/hashicorp/terraform-provider-azuread/internal/common"
)

type Client struct {
	AppRoleAssignedToClient *approleassignedto.AppRoleAssignedToClient
	ServicePrincipalClient  *serviceprincipal.ServicePrincipalClient

	AppRoleAssignmentCache *common.ReadCache[stable.AppRoleAssignment]
	DisableListTop         atomic.Bool
}

func NewClient(o *common.ClientOptions) (*Client, error) {
	appRoleAssignedToClient, err := approleassignedto.NewAppRoleAssignedToClientWithBaseURI(o.Environment.MicrosoftGraph)
	if err != nil {
		return nil, err
	}
	o.Configure(appRoleAssignedToClient.Client)

	servicePrincipalClient, err := serviceprincipal.NewServicePrincipalClientWithBaseURI(o.Environment.MicrosoftGraph)
	if err != nil {
		return nil, err
	}
	o.Configure(servicePrincipalClient.Client)

	return &Client{
		AppRoleAssignedToClient: appRoleAssignedToClient,
		ServicePrincipalClient:  servicePrincipalClient,
		AppRoleAssignmentCache:  common.NewCaseSensitiveItemReadCache[stable.AppRoleAssignment](common.DefaultReadCacheTTL),
	}, nil
}
