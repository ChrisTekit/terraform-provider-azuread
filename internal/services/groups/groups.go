// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package groups

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"strings"

	"github.com/hashicorp/go-azure-helpers/lang/pointer"
	"github.com/hashicorp/go-azure-helpers/lang/response"
	"github.com/hashicorp/go-azure-sdk/microsoft-graph/common-types/beta"
	groupBeta "github.com/hashicorp/go-azure-sdk/microsoft-graph/groups/beta/group"
	memberBeta "github.com/hashicorp/go-azure-sdk/microsoft-graph/groups/beta/member"
	memberofBeta "github.com/hashicorp/go-azure-sdk/microsoft-graph/groups/beta/memberof"
	ownerBeta "github.com/hashicorp/go-azure-sdk/microsoft-graph/groups/beta/owner"
	transitivememberBeta "github.com/hashicorp/go-azure-sdk/microsoft-graph/groups/beta/transitivemember"
	sdkclient "github.com/hashicorp/go-azure-sdk/sdk/client"
	"github.com/hashicorp/terraform-provider-azuread/internal/common"
)

const (
	groupDirectoryObjectPageSize int64 = 999
	groupMemberCacheMaxPages           = 3
)

func groupDefaultMailNickname() string {
	charSet := "0123456789abcdef"
	result := make([]byte, 9)
	for i := range 9 {
		result[i] = charSet[rand.Intn(len(charSet))]
	}
	resultString := string(result)
	return resultString[:8] + "-" + resultString[8:]
}

func groupFindByName(ctx context.Context, client *groupBeta.GroupClient, displayName string) (*[]beta.Group, error) {
	options := groupBeta.ListGroupsOperationOptions{
		Filter: pointer.To(fmt.Sprintf("displayName eq '%s'", displayName)),
	}

	resp, err := client.ListGroups(ctx, options)
	if err != nil {
		return nil, fmt.Errorf("unable to list Groups with filter %q: %v", *options.Filter, err)
	}

	result := make([]beta.Group, 0)
	if resp.Model != nil {
		for _, group := range *resp.Model {
			if group.DisplayName != nil && group.DisplayName.GetOrZero() == displayName {
				result = append(result, group)
			}
		}
	}

	return &result, nil
}

func groupGetAdditional(ctx context.Context, client *groupBeta.GroupClient, id beta.GroupId) (*beta.Group, error) {
	options := groupBeta.GetGroupOperationOptions{
		Select: &[]string{
			"allowExternalSenders",
			"autoSubscribeNewMembers",
			"hideFromAddressLists",
			"hideFromOutlookClients",
		},
	}

	resp, err := client.GetGroup(ctx, id, options)
	if err != nil {
		if response.WasNotFound(resp.HttpResponse) {
			// API returns 404 when these M365-only fields are requested for a group in a non-M365 tenant, so we
			// don't raise an error in this case and proceed as if they are not set.
			// See https://github.com/microsoftgraph/msgraph-metadata/issues/333
			return nil, nil
		}

		return nil, fmt.Errorf("retrieving additional fields: %+v", err)
	}

	return resp.Model, nil
}

func groupListOwnerIDs(ctx context.Context, client *ownerBeta.OwnerClient, id beta.GroupId) ([]string, error) {
	options := ownerBeta.ListOwnersOperationOptions{
		Select: &[]string{"id"},
		Top:    pointer.To(groupDirectoryObjectPageSize),
	}
	resp, err := client.ListOwners(ctx, id, options)
	if err != nil {
		return nil, err
	}
	owners := make([]string, 0)
	if resp.Model != nil {
		for _, o := range *resp.Model {
			if oid := pointer.From(o.DirectoryObject().Id); oid != "" {
				owners = append(owners, oid)
			}
		}
	}
	return owners, nil
}

func groupListMemberIDs(ctx context.Context, client *memberBeta.MemberClient, id beta.GroupId) ([]string, error) {
	options := memberBeta.ListMembersOperationOptions{
		Select: &[]string{"id"},
		Top:    pointer.To(groupDirectoryObjectPageSize),
	}
	resp, err := client.ListMembers(ctx, id, options)
	if err != nil {
		return nil, err
	}
	members := make([]string, 0)
	if resp.Model != nil {
		for _, o := range *resp.Model {
			if mid := pointer.From(o.DirectoryObject().Id); mid != "" {
				members = append(members, mid)
			}
		}
	}
	return members, nil
}

// groupListMemberIDsBounded lists up to maxPages pages (maxPages * 999 items)
// of group member IDs for speculative read-cache population so very large groups
// (e.g. licensing groups with 50k+ members) never trigger unbounded paging or
// timeout cascades. Any member outside the cached prefix falls back cleanly to
// direct groupGetMember.
func groupListMemberIDsBounded(ctx context.Context, client *memberBeta.MemberClient, id beta.GroupId, maxPages int) ([]string, error) {
	options := memberBeta.ListMembersOperationOptions{
		Select: &[]string{"id"},
		Top:    pointer.To(groupDirectoryObjectPageSize),
	}
	opts := sdkclient.RequestOptions{
		ContentType:         "application/json; charset=utf-8",
		ExpectedStatusCodes: []int{http.StatusOK},
		HttpMethod:          http.MethodGet,
		OptionsObject:       options,
		Pager:               common.NewBoundedODataNextLinkPager(maxPages),
		Path:                fmt.Sprintf("%s/members", id.ID()),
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
		Values *[]json.RawMessage `json:"value"`
	}
	if err := resp.Unmarshal(&values); err != nil {
		return nil, err
	}
	members := make([]string, 0)
	if values.Values != nil {
		for _, raw := range *values.Values {
			var obj struct {
				Id *string `json:"id"`
			}
			if err := json.Unmarshal(raw, &obj); err == nil && obj.Id != nil && *obj.Id != "" {
				members = append(members, *obj.Id)
			}
		}
	}
	return members, nil
}

func groupListTransitiveMemberIDs(ctx context.Context, client *transitivememberBeta.TransitiveMemberClient, id beta.GroupId) ([]string, error) {
	options := transitivememberBeta.ListTransitiveMembersOperationOptions{
		Select: &[]string{"id"},
		Top:    pointer.To(groupDirectoryObjectPageSize),
	}
	resp, err := client.ListTransitiveMembers(ctx, id, options)
	if err != nil {
		return nil, err
	}
	members := make([]string, 0)
	if resp.Model != nil {
		for _, o := range *resp.Model {
			if mid := pointer.From(o.DirectoryObject().Id); mid != "" {
				members = append(members, mid)
			}
		}
	}
	return members, nil
}

func groupListAdministrativeUnitIDs(ctx context.Context, client *memberofBeta.MemberOfClient, id beta.GroupId) ([]string, error) {
	options := memberofBeta.ListMemberOfsOperationOptions{
		Select: &[]string{"id"},
		Top:    pointer.To(groupDirectoryObjectPageSize),
	}
	resp, err := client.ListMemberOfs(ctx, id, options)
	if err != nil {
		return nil, err
	}
	auIDs := make([]string, 0)
	sawUntyped := false
	if resp.Model != nil {
		for _, obj := range *resp.Model {
			switch obj.(type) {
			case beta.AdministrativeUnit:
				if aid := pointer.From(obj.DirectoryObject().Id); aid != "" {
					auIDs = append(auIDs, aid)
				}
			case beta.RawDirectoryObjectImpl:
				// If Graph omitted @odata.type under $select=id, fall back to an
				// unprojected listing so administrative units are never silently dropped.
				sawUntyped = true
			}
		}
	}
	if sawUntyped {
		fallbackResp, fallbackErr := client.ListMemberOfs(ctx, id, memberofBeta.ListMemberOfsOperationOptions{
			Top: pointer.To(groupDirectoryObjectPageSize),
		})
		if fallbackErr != nil {
			return nil, fallbackErr
		}
		auIDs = make([]string, 0)
		if fallbackResp.Model != nil {
			for _, obj := range *fallbackResp.Model {
				if _, ok := obj.(beta.AdministrativeUnit); ok {
					if aid := pointer.From(obj.DirectoryObject().Id); aid != "" {
						auIDs = append(auIDs, aid)
					}
				}
			}
		}
	}
	return auIDs, nil
}

func groupGetMember(ctx context.Context, client *memberBeta.MemberClient, id beta.GroupIdMemberId) (*beta.DirectoryObject, error) {
	options := memberBeta.ListMembersOperationOptions{
		Filter: pointer.To(fmt.Sprintf("id eq '%s'", id.DirectoryObjectId)),
		Select: &[]string{"id"},
	}

	resp, err := client.ListMembers(ctx, beta.NewGroupID(id.GroupId), options)
	if err != nil {
		if response.WasNotFound(resp.HttpResponse) {
			return nil, nil
		}
		return nil, err
	}

	if resp.Model != nil {
		for _, member := range *resp.Model {
			if member.DirectoryObject().Id != nil && strings.EqualFold(*member.DirectoryObject().Id, id.DirectoryObjectId) {
				return &member, nil
			}
		}
	}

	return nil, nil
}
