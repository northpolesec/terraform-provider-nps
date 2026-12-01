// Copyright 2026 North Pole Security, Inc.
package provider

import (
	"context"
	"fmt"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"google.golang.org/protobuf/proto"

	svcpb "buf.build/gen/go/northpolesec/workshop-api/grpc/go/workshop/v1/workshopv1grpc"
	apipb "buf.build/gen/go/northpolesec/workshop-api/protocolbuffers/go/workshop/v1"
)

var _ resource.Resource = &GroupResource{}
var _ resource.ResourceWithImportState = &GroupResource{}
var _ resource.ResourceWithIdentity = &GroupResource{}

// Workshop stores every username in lowercase. Read returns the stored name
// and resolveMembers matches it exactly, so a mixed-case member would fail the
// lookup or show a diff on every plan.
var noUppercase = regexp.MustCompile(`^[^\p{Lu}]*$`)

func NewGroupResource() resource.Resource {
	return &GroupResource{}
}

// GroupResource manages a local (not directory-synced) Workshop group.
type GroupResource struct {
	client svcpb.WorkshopServiceClient
}

type GroupIdentityModel struct {
	ID types.String `tfsdk:"id"`
}

type GroupResourceModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Tags        types.Set    `tfsdk:"tags"`
	Members     types.Set    `tfsdk:"members"`
}

func (r *GroupResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_workshop_group"
}

func (r *GroupResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The `nps_workshop_group` resource manages a local Workshop group: a group that Workshop owns, not one synced from an identity provider. Local groups work in every directory type, so a directory sync tenant can use one for exceptions. Groups synced from the identity provider cannot be managed or imported with this resource.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The Workshop ID of the group.",
				Computed:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				MarkdownDescription: "The name of the group. Changing the name renames the group in place.",
				Required:            true,
			},
			"description": schema.StringAttribute{
				MarkdownDescription: "A description of the group.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
			},
			"tags": schema.SetAttribute{
				MarkdownDescription: "Tags to assign to the group. When set, this is the full set of the group's tags. When omitted, the provider leaves the group's tags alone, so `nps_workshop_tag` can assign tags to this group by name; do not use both for one group. A tag applies to hosts only when it is in the enabled tag order (`nps_workshop_tag_order`).",
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				PlanModifiers: []planmodifier.Set{
					setplanmodifier.UseStateForUnknown(),
				},
			},
			"members": schema.SetAttribute{
				MarkdownDescription: "Usernames of the group's members. When set, this is the full membership: the provider adds and removes users to match it, and an empty set removes every member. When omitted, the provider does not manage membership. Each username must belong to an existing Workshop user, because the provider does not create users. Workshop stores usernames in lowercase.",
				Optional:            true,
				ElementType:         types.StringType,
				Validators: []validator.Set{
					setvalidator.ValueStringsAre(
						stringvalidator.LengthAtLeast(1),
						stringvalidator.RegexMatches(noUppercase, "must be lowercase, because Workshop stores usernames in lowercase"),
					),
				},
			},
		},
	}
}

func (r *GroupResource) IdentitySchema(ctx context.Context, req resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = identityschema.Schema{
		Attributes: map[string]identityschema.Attribute{
			"id": identityschema.StringAttribute{
				RequiredForImport: true,
			},
		},
	}
}

func (r *GroupResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}

	pd, ok := req.ProviderData.(*NPSProviderResourceData)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected NPSProviderResourceData, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)
		return
	}

	r.client = pd.Client
}

// getGroup returns the group with the given ID, or nil if there is none.
// Workshop has no GetGroup RPC.
func (r *GroupResource) getGroup(ctx context.Context, id string) (*apipb.Group, error) {
	ret, err := r.client.ListGroups(ctx, apipb.ListGroupsRequest_builder{
		Filter:   proto.String(fmt.Sprintf("id = %q", id)),
		PageSize: proto.Int32(1),
	}.Build())
	if err != nil {
		return nil, fmt.Errorf("failed to list groups: %w", err)
	}
	for _, g := range ret.GetGroups() {
		if g.GetId() == id {
			return g, nil
		}
	}
	return nil, nil
}

// resolveMembers maps each username in members to its user ID. It returns nil
// when members is null, which means membership is not managed. It resolves
// every username before the caller writes anything, so an unknown username
// fails without side effects.
func (r *GroupResource) resolveMembers(ctx context.Context, members types.Set, diags *diag.Diagnostics) map[string]string {
	if members.IsNull() || members.IsUnknown() {
		return nil
	}
	var usernames []string
	diags.Append(members.ElementsAs(ctx, &usernames, false)...)
	if diags.HasError() {
		return nil
	}

	ids := make(map[string]string, len(usernames))
	for _, username := range usernames {
		ret, err := r.client.ListUsers(ctx, apipb.ListUsersRequest_builder{
			Filter:   proto.String(fmt.Sprintf("username = %q", username)),
			PageSize: proto.Int32(2),
		}.Build())
		if err != nil {
			diags.AddError("Client Error", fmt.Sprintf("Failed to look up user %q: %v", username, err))
			return nil
		}
		var id string
		for _, u := range ret.GetUsers() {
			if u.GetUsername() == username {
				id = u.GetId()
			}
		}
		if id == "" {
			diags.AddAttributeError(path.Root("members"), "Unknown Group Member",
				fmt.Sprintf("No Workshop user has the username %q. The provider does not create users. In a directory sync tenant, users come from the identity provider.", username))
			return nil
		}
		ids[id] = username
	}
	return ids
}

// listMembers returns every member of the group.
func (r *GroupResource) listMembers(ctx context.Context, groupID string) ([]*apipb.User, error) {
	return collectPages(func(page int) ([]*apipb.User, bool, error) {
		ret, err := r.client.ListGroupMembers(ctx, apipb.ListGroupMembersRequest_builder{
			GroupId:  proto.String(groupID),
			PageSize: proto.Int32(int32(listPageSize)),
			// ListGroupMembers pages are zero-based, unlike the other list RPCs.
			Page: proto.Int32(int32(page - 1)),
		}.Build())
		if err != nil {
			return nil, false, err
		}
		members := ret.GetMembers()
		return members, pageHasMore(len(members), ret.GetMore()), nil
	}, func(u *apipb.User) string {
		return u.GetId()
	})
}

// setMembers adds and removes users so the group's membership is exactly
// want, a map of user ID to username.
func (r *GroupResource) setMembers(ctx context.Context, groupID string, want map[string]string) error {
	current, err := r.listMembers(ctx, groupID)
	if err != nil {
		return fmt.Errorf("failed to list group members: %w", err)
	}
	have := make(map[string]bool, len(current))
	for _, u := range current {
		have[u.GetId()] = true
		if _, ok := want[u.GetId()]; ok {
			continue
		}
		if _, err := r.client.RemoveUserFromGroup(ctx, apipb.RemoveUserFromGroupRequest_builder{
			UserId:  proto.String(u.GetId()),
			GroupId: proto.String(groupID),
		}.Build()); err != nil {
			return fmt.Errorf("failed to remove user %q from group: %w", u.GetUsername(), err)
		}
	}
	for id, username := range want {
		if have[id] {
			continue
		}
		if _, err := r.client.AddUserToGroup(ctx, apipb.AddUserToGroupRequest_builder{
			UserId:  proto.String(id),
			GroupId: proto.String(groupID),
		}.Build()); err != nil {
			return fmt.Errorf("failed to add user %q to group: %w", username, err)
		}
	}
	return nil
}

func modelTags(ctx context.Context, tags types.Set, diags *diag.Diagnostics) []string {
	var out []string
	if !tags.IsNull() && !tags.IsUnknown() {
		diags.Append(tags.ElementsAs(ctx, &out, false)...)
	}
	return out
}

func (r *GroupResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data GroupResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	want := r.resolveMembers(ctx, data.Members, &resp.Diagnostics)
	tags := modelTags(ctx, data.Tags, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	ret, err := r.client.CreateGroup(ctx, apipb.CreateGroupRequest_builder{
		Name:        proto.String(data.Name.ValueString()),
		Description: proto.String(data.Description.ValueString()),
		Tags:        tags,
	}.Build())
	if err != nil {
		resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to create group: %v", err))
		return
	}
	tflog.Info(ctx, fmt.Sprintf("Created group %q with ID %s", data.Name.ValueString(), ret.GetId()))

	data.ID = types.StringValue(ret.GetId())
	if data.Tags.IsUnknown() {
		data.Tags = types.SetValueMust(types.StringType, nil)
	}

	// Save the new ID before the membership writes. If one fails, Terraform
	// keeps the group as tainted instead of losing track of it.
	resp.Diagnostics.Append(resp.Identity.Set(ctx, GroupIdentityModel{ID: data.ID})...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if want != nil {
		if err := r.setMembers(ctx, ret.GetId(), want); err != nil {
			resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to set group members: %v", err))
		}
	}
}

func (r *GroupResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data GroupResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	g, err := r.getGroup(ctx, data.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Client Error", err.Error())
		return
	}
	if g == nil {
		tflog.Info(ctx, fmt.Sprintf("Group %s not found", data.ID.ValueString()))
		resp.State.RemoveResource(ctx)
		return
	}
	if g.GetType() != apipb.DirectoryType_DIRECTORY_TYPE_LOCAL {
		resp.Diagnostics.AddError("Unsupported Group",
			fmt.Sprintf("Group %q (%s) is synced from the identity provider, which manages it. nps_workshop_group manages only local groups.", g.GetName(), g.GetId()))
		return
	}

	data.Name = types.StringValue(g.GetName())
	data.Description = types.StringValue(g.GetDescription())
	tags, d := types.SetValueFrom(ctx, types.StringType, g.GetTags())
	resp.Diagnostics.Append(d...)
	data.Tags = tags

	if !data.Members.IsNull() {
		members, err := r.listMembers(ctx, g.GetId())
		if err != nil {
			resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to list group members: %v", err))
			return
		}
		usernames := make([]string, 0, len(members))
		for _, u := range members {
			usernames = append(usernames, u.GetUsername())
		}
		set, d := types.SetValueFrom(ctx, types.StringType, usernames)
		resp.Diagnostics.Append(d...)
		data.Members = set
	}
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.Identity.Set(ctx, GroupIdentityModel{ID: data.ID})...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *GroupResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state GroupResourceModel
	var configTags types.Set
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("tags"), &configTags)...)
	if resp.Diagnostics.HasError() {
		return
	}

	want := r.resolveMembers(ctx, plan.Members, &resp.Diagnostics)
	tags := modelTags(ctx, plan.Tags, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	id := state.ID.ValueString()
	if !plan.Name.Equal(state.Name) || !plan.Description.Equal(state.Description) || !plan.Tags.Equal(state.Tags) {
		// UpdateGroup replaces the full tag set. When tags are not managed
		// here, send the current tags so a tag that nps_workshop_tag assigned
		// since the last refresh survives.
		if configTags.IsNull() {
			g, err := r.getGroup(ctx, id)
			if err != nil {
				resp.Diagnostics.AddError("Client Error", err.Error())
				return
			}
			if g == nil {
				resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Group %s no longer exists", id))
				return
			}
			tags = g.GetTags()
		}

		if _, err := r.client.UpdateGroup(ctx, apipb.UpdateGroupRequest_builder{
			Id:          proto.String(id),
			Name:        proto.String(plan.Name.ValueString()),
			Description: proto.String(plan.Description.ValueString()),
			Tags:        tags,
		}.Build()); err != nil {
			resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to update group: %v", err))
			return
		}
	}

	if want != nil {
		if err := r.setMembers(ctx, id, want); err != nil {
			resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to set group members: %v", err))
			return
		}
	}

	resp.Diagnostics.Append(resp.Identity.Set(ctx, GroupIdentityModel{ID: plan.ID})...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *GroupResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data GroupResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Workshop removes the group's memberships with the group.
	_, err := r.client.DeleteGroup(ctx, apipb.DeleteGroupRequest_builder{
		Id: proto.String(data.ID.ValueString()),
	}.Build())
	if err != nil && !isDeleteNoOp(err) {
		resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to delete group: %v", err))
	}
}

func (r *GroupResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughWithIdentity(ctx, path.Root("id"), path.Root("id"), req, resp)
}
