// Copyright 2025 North Pole Security, Inc.
package provider

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/list"
	listschema "github.com/hashicorp/terraform-plugin-framework/list/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"google.golang.org/protobuf/proto"

	svcpb "buf.build/gen/go/northpolesec/workshop-api/grpc/go/workshop/v1/workshopv1grpc"
	apipb "buf.build/gen/go/northpolesec/workshop-api/protocolbuffers/go/workshop/v1"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &TagResource{}
var _ resource.ResourceWithImportState = &TagResource{}
var _ resource.ResourceWithIdentity = &TagResource{}
var _ list.ListResource = &TagResource{}
var _ list.ListResourceWithConfigure = &TagResource{}

var errNotFound = errors.New("not found")

func NewTagResource() resource.Resource {
	return &TagResource{}
}

func NewTagListResource() list.ListResource {
	return &TagResource{}
}

// TagResource defines the resource implementation.
type TagResource struct {
	client svcpb.WorkshopServiceClient
}

// TagIdentityModel describes the identity data model.
type TagIdentityModel struct {
	Name types.String `tfsdk:"name"`
}

// TagResourceModel describes the resource data model.
type TagResourceModel struct {
	Name            types.String `tfsdk:"name"`
	GroupNames      types.Set    `tfsdk:"group_names"`
	GroupIdpIds     types.Set    `tfsdk:"group_idp_ids"`
	DepartmentNames types.Set    `tfsdk:"department_names"`
	CostCenterNames types.Set    `tfsdk:"cost_center_names"`
}

// groupRef identifies a directory group by one of its user-facing
// identifiers. field is either "name" or "idp_id".
type groupRef struct {
	field string
	value string
}

func listGroupsPage(ret *apipb.ListGroupsResponse) ([]*apipb.Group, bool) {
	groups := ret.GetGroups()
	return groups, pageHasMore(len(groups), ret.GetMore())
}

func listTagsPage(ret *apipb.ListTagsResponse) ([]*apipb.TagStats, bool) {
	tags := ret.GetTags()
	return tags, pageHasMore(len(tags), ret.GetMore())
}

// resolvedGroupRef pairs a user-supplied group reference with the resolved
// group object.
type resolvedGroupRef struct {
	ref groupRef
	g   *apipb.Group
}

func (r *TagResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_workshop_tag"
	// The tag name is the identity and RenameTag changes it in place, so the
	// identity is mutable across the resource's life.
	resp.ResourceBehavior.MutableIdentity = true
}

func (r *TagResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "The nps_workshop_tag resource manages tags and their assignment to directory groups, departments and cost centers. Creating a tag does not enable it: a tag has no effect until it is added to the tag ordering managed by the nps_workshop_tag_order resource. A tag that is not in the ordering will not apply to any host. Use nps_workshop_tag_order to enable a tag and set its precedence relative to other tags.",
		MarkdownDescription: "The `nps_workshop_tag` resource manages tags and their assignment to directory groups, departments and cost centers. Creating a tag does not enable it: a tag has no effect until it is added to the tag ordering managed by the `nps_workshop_tag_order` resource. A tag that is not in the ordering will not apply to any host. Use `nps_workshop_tag_order` to enable a tag and set its precedence relative to other tags.",

		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				Description:         "The name for this tag. Changing the name renames the tag in place: its group, department and cost center assignments, rules, sync settings and position in the tag ordering are all preserved.",
				MarkdownDescription: "The name for this tag. Changing the name renames the tag in place: its group, department and cost center assignments, rules, sync settings and position in the tag ordering are all preserved.",
				Required:            true,
			},
			"group_names": schema.SetAttribute{
				Description:         "Names of directory groups this tag should be assigned to. Workshop manages group tags by internal ID; the provider resolves each name via ListGroups and merges this tag into the group's existing tags. A name that matches zero or more than one group is an error.",
				MarkdownDescription: "Names of directory groups this tag should be assigned to. Workshop manages group tags by internal ID; the provider resolves each name via `ListGroups` and merges this tag into the group's existing tags. A name that matches zero or more than one group is an error.",
				Optional:            true,
				ElementType:         types.StringType,
			},
			"group_idp_ids": schema.SetAttribute{
				Description:         "Identity-provider IDs of directory groups this tag should be assigned to. Resolved and merged the same way as group_names.",
				MarkdownDescription: "Identity-provider IDs of directory groups this tag should be assigned to. Resolved and merged the same way as `group_names`.",
				Optional:            true,
				ElementType:         types.StringType,
			},
			"department_names": schema.SetAttribute{
				Description:         "Names of departments this tag should be assigned to. Workshop derives departments from the department attribute of directory users, so a department exists only while at least one user has it. The provider merges this tag into the department's existing tags. A name that matches no department is an error.",
				MarkdownDescription: "Names of departments this tag should be assigned to. Workshop derives departments from the department attribute of directory users, so a department exists only while at least one user has it. The provider merges this tag into the department's existing tags. A name that matches no department is an error.",
				Optional:            true,
				ElementType:         types.StringType,
			},
			"cost_center_names": schema.SetAttribute{
				Description:         "Names of cost centers this tag should be assigned to. Workshop derives cost centers from the cost center attribute of directory users, so a cost center exists only while at least one user has it. The provider merges this tag into the cost center's existing tags. A name that matches no cost center is an error.",
				MarkdownDescription: "Names of cost centers this tag should be assigned to. Workshop derives cost centers from the cost center attribute of directory users, so a cost center exists only while at least one user has it. The provider merges this tag into the cost center's existing tags. A name that matches no cost center is an error.",
				Optional:            true,
				ElementType:         types.StringType,
			},
		},
	}
}

func (r *TagResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

// modelGroupRefs collects the group references declared in the model.
func modelGroupRefs(ctx context.Context, data TagResourceModel, diags *diag.Diagnostics) []groupRef {
	names := setStrings(ctx, data.GroupNames, diags)
	idpIDs := setStrings(ctx, data.GroupIdpIds, diags)

	refs := make([]groupRef, 0, len(names)+len(idpIDs))
	for _, n := range names {
		refs = append(refs, groupRef{field: "name", value: n})
	}
	for _, id := range idpIDs {
		refs = append(refs, groupRef{field: "idp_id", value: id})
	}
	return refs
}

// resolveGroup looks up the single group matching ref. It returns
// errNotFound if no group matches, and an error if more than one does.
func (r *TagResource) resolveGroup(ctx context.Context, ref groupRef) (*apipb.Group, error) {
	filter := fmt.Sprintf("%s = %q", ref.field, ref.value)
	groups, err := collectPages(func(page int) ([]*apipb.Group, bool, error) {
		ret, err := r.client.ListGroups(ctx, apipb.ListGroupsRequest_builder{
			Filter:   proto.String(filter),
			PageSize: proto.Int32(int32(listPageSize)),
			Page:     proto.Int32(int32(page)),
		}.Build())
		if err != nil {
			return nil, false, err
		}
		groups, more := listGroupsPage(ret)
		return groups, more, nil
	}, func(group *apipb.Group) string {
		return group.GetId()
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list groups with filter %q: %w", filter, err)
	}

	// Filter to exact matches defensively, in case the server treats the
	// filter as a substring or case-insensitive match.
	var matches []*apipb.Group
	for _, g := range groups {
		switch ref.field {
		case "name":
			if g.GetName() == ref.value {
				matches = append(matches, g)
			}
		case "idp_id":
			if g.GetIdpId() == ref.value {
				matches = append(matches, g)
			}
		}
	}

	switch len(matches) {
	case 0:
		return nil, fmt.Errorf("%w: no group with %s %q", errNotFound, ref.field, ref.value)
	case 1:
		return matches[0], nil
	default:
		return nil, fmt.Errorf("%d groups match %s %q; cannot disambiguate", len(matches), ref.field, ref.value)
	}
}

// namedTarget is a department or cost center. Workshop derives both from an
// attribute of directory users, keys their tags by name, and lists one only
// while at least one user has it.
type namedTarget struct {
	name string
	tags []string
}

type namedKind struct {
	noun   string
	attr   func(*TagResourceModel) *types.Set
	list   func(ctx context.Context, filter string, page int) ([]namedTarget, bool, error)
	update func(ctx context.Context, name string, tags []string) error
}

func (r *TagResource) namedKinds() []namedKind {
	return []namedKind{
		{
			noun: "department",
			attr: func(m *TagResourceModel) *types.Set { return &m.DepartmentNames },
			list: func(ctx context.Context, filter string, page int) ([]namedTarget, bool, error) {
				ret, err := r.client.ListDepartments(ctx, apipb.ListDepartmentsRequest_builder{
					Filter:   proto.String(filter),
					PageSize: proto.Int32(int32(listPageSize)),
					Page:     proto.Int32(int32(page)),
				}.Build())
				if err != nil {
					return nil, false, err
				}
				var out []namedTarget
				for _, d := range ret.GetDepartments() {
					out = append(out, namedTarget{name: d.GetName(), tags: d.GetTags()})
				}
				return out, pageHasMore(len(out), ret.GetMore()), nil
			},
			update: func(ctx context.Context, name string, tags []string) error {
				_, err := r.client.UpdateDepartmentTags(ctx, apipb.UpdateDepartmentTagsRequest_builder{
					Name: proto.String(name),
					Tags: tags,
				}.Build())
				return err
			},
		},
		{
			noun: "cost center",
			attr: func(m *TagResourceModel) *types.Set { return &m.CostCenterNames },
			list: func(ctx context.Context, filter string, page int) ([]namedTarget, bool, error) {
				ret, err := r.client.ListCostCenters(ctx, apipb.ListCostCentersRequest_builder{
					Filter:   proto.String(filter),
					PageSize: proto.Int32(int32(listPageSize)),
					Page:     proto.Int32(int32(page)),
				}.Build())
				if err != nil {
					return nil, false, err
				}
				var out []namedTarget
				for _, c := range ret.GetCostCenters() {
					out = append(out, namedTarget{name: c.GetName(), tags: c.GetTags()})
				}
				return out, pageHasMore(len(out), ret.GetMore()), nil
			},
			update: func(ctx context.Context, name string, tags []string) error {
				_, err := r.client.UpdateCostCenterTags(ctx, apipb.UpdateCostCenterTagsRequest_builder{
					Name: proto.String(name),
					Tags: tags,
				}.Build())
				return err
			},
		},
	}
}

func setStrings(ctx context.Context, s types.Set, diags *diag.Diagnostics) []string {
	var out []string
	if !s.IsNull() && !s.IsUnknown() {
		diags.Append(s.ElementsAs(ctx, &out, false)...)
	}
	return out
}

func (k namedKind) resolve(ctx context.Context, name string) (namedTarget, error) {
	filter := fmt.Sprintf("name = %q", name)
	targets, err := collectPages(func(page int) ([]namedTarget, bool, error) {
		return k.list(ctx, filter, page)
	}, func(t namedTarget) string {
		return t.name
	})
	if err != nil {
		return namedTarget{}, fmt.Errorf("failed to list %ss with filter %q: %w", k.noun, filter, err)
	}

	// Match exactly, in case the server treats the filter as a substring or
	// case-insensitive match. Names are unique within a kind.
	for _, t := range targets {
		if t.name == name {
			return t, nil
		}
	}
	return namedTarget{}, fmt.Errorf("%w: no directory user has %s %q", errNotFound, k.noun, name)
}

// resolveAll resolves names in order. With skipMissing, it drops names that
// no directory user has instead of failing.
func (k namedKind) resolveAll(ctx context.Context, names []string, skipMissing bool) ([]namedTarget, error) {
	var out []namedTarget
	for _, name := range names {
		t, err := k.resolve(ctx, name)
		if skipMissing && errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

// namedDiff holds the targets of one kind that gain or lose the tag.
type namedDiff struct {
	kind        namedKind
	add, remove []namedTarget
}

// namedDiffs diffs the department and cost center names from state to plan.
// It resolves every planned target before any write, so a missing one fails
// the whole apply. Removed targets that are already gone are skipped.
func (r *TagResource) namedDiffs(ctx context.Context, plan, state TagResourceModel, diags *diag.Diagnostics) []namedDiff {
	var diffs []namedDiff
	for _, k := range r.namedKinds() {
		planNames := setStrings(ctx, *k.attr(&plan), diags)
		stateNames := setStrings(ctx, *k.attr(&state), diags)
		if diags.HasError() {
			return nil
		}
		add, err := k.resolveAll(ctx, planNames, false)
		if err != nil {
			diags.AddError("Client Error", fmt.Sprintf("Failed to resolve %s: %v", k.noun, err))
			return nil
		}
		removed := slices.DeleteFunc(stateNames, func(n string) bool { return slices.Contains(planNames, n) })
		remove, err := k.resolveAll(ctx, removed, true)
		if err != nil {
			diags.AddError("Client Error", fmt.Sprintf("Failed to resolve %s: %v", k.noun, err))
			return nil
		}
		diffs = append(diffs, namedDiff{kind: k, add: add, remove: remove})
	}
	return diffs
}

func (k namedKind) setTag(ctx context.Context, t namedTarget, tag string, present bool) error {
	newTags, changed := withTag(t.tags, tag, present)
	if !changed {
		return nil
	}
	return k.update(ctx, t.name, newTags)
}

// withTag returns tags with tag added (present) or removed (!present), and
// whether that changed anything.
func withTag(tags []string, tag string, present bool) ([]string, bool) {
	if slices.Contains(tags, tag) == present {
		return tags, false
	}
	if present {
		return append(slices.Clone(tags), tag), true
	}
	return slices.DeleteFunc(slices.Clone(tags), func(t string) bool { return t == tag }), true
}

// setGroupTag adds (present) or removes (!present) tag from the group,
// preserving the group's other attributes. It is a no-op if the group is
// already in the desired state.
func (r *TagResource) setGroupTag(ctx context.Context, g *apipb.Group, tag string, present bool) error {
	newTags, changed := withTag(g.GetTags(), tag, present)
	if !changed {
		return nil
	}

	// Echo the existing name and description back so UpdateGroup only mutates
	// the tag list.
	_, err := r.client.UpdateGroup(ctx, apipb.UpdateGroupRequest_builder{
		Id:          proto.String(g.GetId()),
		Name:        proto.String(g.GetName()),
		Description: proto.String(g.GetDescription()),
		Tags:        newTags,
	}.Build())
	return err
}

func (r *TagResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data TagResourceModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	refs := modelGroupRefs(ctx, data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// Pre-resolve every target before touching the backend so typos, missing
	// targets, and ambiguous matches surface before we create the tag and
	// leave orphan state behind.
	resolved := make([]resolvedGroupRef, 0, len(refs))
	for _, ref := range refs {
		g, err := r.resolveGroup(ctx, ref)
		if err != nil {
			resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to resolve group %s %q: %v", ref.field, ref.value, err))
			return
		}
		resolved = append(resolved, resolvedGroupRef{ref, g})
	}
	namedDiffs := r.namedDiffs(ctx, data, TagResourceModel{}, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	tag := data.Name.ValueString()
	if _, err := r.client.CreateTag(ctx, apipb.CreateTagRequest_builder{
		Tag: proto.String(tag),
	}.Build()); err != nil {
		resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to create tag: %v", err))
		return
	}
	tflog.Info(ctx, fmt.Sprintf("Created tag: %q", tag))

	// Track successful assignments so we can best-effort revert them if a
	// later assignment fails.
	var assigned []resolvedGroupRef
	for _, rr := range resolved {
		if err := r.setGroupTag(ctx, rr.g, tag, true); err != nil {
			resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to assign tag to group %s %q: %v", rr.ref.field, rr.ref.value, err))
			r.rollbackCreate(ctx, tag, assigned)
			return
		}
		assigned = append(assigned, rr)
	}
	for _, d := range namedDiffs {
		for _, t := range d.add {
			if err := d.kind.setTag(ctx, t, tag, true); err != nil {
				resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to assign tag to %s %q: %v", d.kind.noun, t.name, err))
				r.rollbackCreate(ctx, tag, assigned)
				return
			}
		}
	}

	resp.Diagnostics.Append(resp.Identity.Set(ctx, TagIdentityModel{Name: data.Name})...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// rollbackCreate makes a best-effort attempt to undo a partially-applied
// Create: it strips the tag from each group that was successfully assigned
// and then deletes the tag itself, which also removes it from every
// department and cost center. Failures are logged but not surfaced, since the
// original Create error has already been recorded and a follow-up terraform
// apply will reconcile any residue.
func (r *TagResource) rollbackCreate(ctx context.Context, tag string, assigned []resolvedGroupRef) {
	for _, done := range assigned {
		// Re-resolve so the group's current tag list is fresh; using the
		// stale snapshot would no-op since it doesn't yet include the tag.
		fresh, err := r.resolveGroup(ctx, done.ref)
		if err != nil {
			tflog.Warn(ctx, fmt.Sprintf("rollback: failed to re-resolve group %s %q: %v", done.ref.field, done.ref.value, err))
			continue
		}
		if err := r.setGroupTag(ctx, fresh, tag, false); err != nil {
			tflog.Warn(ctx, fmt.Sprintf("rollback: failed to unassign tag from group %s %q: %v", done.ref.field, done.ref.value, err))
		}
	}
	if _, err := r.client.DeleteTag(ctx, apipb.DeleteTagRequest_builder{
		Tag: proto.String(tag),
	}.Build()); err != nil {
		tflog.Warn(ctx, fmt.Sprintf("rollback: failed to delete tag %q: %v", tag, err))
	}
}

func (r *TagResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data TagResourceModel

	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	ret, err := r.client.ListTags(ctx, apipb.ListTagsRequest_builder{
		Filter:   proto.String("tag = \"" + data.Name.ValueString() + "\""),
		PageSize: proto.Uint32(1),
	}.Build())
	if err != nil {
		resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to list tags: %v", err))
		return
	}
	if len(ret.GetTags()) == 0 {
		tflog.Info(ctx, fmt.Sprintf("Tag %q not found", data.Name.ValueString()))
		resp.State.RemoveResource(ctx)
		return
	}

	// Reconcile group assignments: keep only the groups that still exist and
	// still carry this tag. Anything else has drifted and will be re-applied
	// on the next plan.
	refs := modelGroupRefs(ctx, data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	tag := data.Name.ValueString()
	var names, idpIDs []string
	for _, ref := range refs {
		g, err := r.resolveGroup(ctx, ref)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to resolve group %s %q: %v", ref.field, ref.value, err))
			return
		}
		if !slices.Contains(g.GetTags(), tag) {
			continue
		}
		switch ref.field {
		case "name":
			names = append(names, ref.value)
		case "idp_id":
			idpIDs = append(idpIDs, ref.value)
		}
	}

	for _, k := range r.namedKinds() {
		targets, err := k.resolveAll(ctx, setStrings(ctx, *k.attr(&data), &resp.Diagnostics), true)
		if err != nil {
			resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to resolve %s: %v", k.noun, err))
			return
		}
		var kept []string
		for _, t := range targets {
			if slices.Contains(t.tags, tag) {
				kept = append(kept, t.name)
			}
		}
		*k.attr(&data) = stringSetOrNull(ctx, kept, &resp.Diagnostics)
	}

	data.GroupNames = stringSetOrNull(ctx, names, &resp.Diagnostics)
	data.GroupIdpIds = stringSetOrNull(ctx, idpIDs, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.Identity.Set(ctx, TagIdentityModel{Name: data.Name})...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// stringSetOrNull builds a set from values, returning a null set (rather than
// an empty one) when there are no values so it matches an unset attribute.
func stringSetOrNull(ctx context.Context, values []string, diags *diag.Diagnostics) types.Set {
	if len(values) == 0 {
		return types.SetNull(types.StringType)
	}
	set, d := types.SetValueFrom(ctx, types.StringType, values)
	diags.Append(d...)
	return set
}

// unionSets returns the strings in a or b, or a null set if there are none.
func unionSets(ctx context.Context, a, b types.Set, diags *diag.Diagnostics) types.Set {
	all := append(setStrings(ctx, a, diags), setStrings(ctx, b, diags)...)
	return stringSetOrNull(ctx, slices.Compact(slices.Sorted(slices.Values(all))), diags)
}

func (r *TagResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state TagResourceModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	planRefs := modelGroupRefs(ctx, plan, &resp.Diagnostics)
	stateRefs := modelGroupRefs(ctx, state, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// Rename first, so the group reconciliation below operates on the new name.
	// RenameTag preserves every assignment, rule and setting attached to the
	// tag; replacing the resource instead would discard all of them.
	if !plan.Name.Equal(state.Name) {
		if _, err := r.client.RenameTag(ctx, apipb.RenameTagRequest_builder{
			Tag:    proto.String(state.Name.ValueString()),
			NewTag: proto.String(plan.Name.ValueString()),
		}.Build()); err != nil {
			resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to rename tag %q to %q: %v", state.Name.ValueString(), plan.Name.ValueString(), err))
			return
		}
		tflog.Info(ctx, fmt.Sprintf("Renamed tag %q to %q", state.Name.ValueString(), plan.Name.ValueString()))

		// Commit the new name straight away, keeping the group assignments from
		// prior state. The rename has already happened and there is no undo, so
		// if the group reconciliation below fails we must still leave state
		// pointing at the name the tag now has: otherwise the next refresh looks
		// up the old name, finds nothing, drops the resource from state, and
		// leaves the renamed tag orphaned. Read reconciles the group lists
		// against the server, so a stale list here is recovered on the next plan.
		state.Name = plan.Name
		resp.Diagnostics.Append(resp.Identity.Set(ctx, TagIdentityModel{Name: plan.Name})...)
		resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}

	// Key the diff by the resolved group ID so two refs that alias the same
	// group (e.g. one by name, one by idp_id) collapse to a single target and
	// don't produce spurious remove-then-add operations or, worse, strip the
	// tag when only the alias form changed. Skip groups that no longer exist
	// in state: they can't be unassigned anyway and TF will reconcile next run.
	resolveSet := func(refs []groupRef, skipMissing bool) (map[string]resolvedGroupRef, bool) {
		out := make(map[string]resolvedGroupRef, len(refs))
		for _, ref := range refs {
			g, err := r.resolveGroup(ctx, ref)
			if err != nil {
				if skipMissing && errors.Is(err, errNotFound) {
					continue
				}
				resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to resolve group %s %q: %v", ref.field, ref.value, err))
				return nil, false
			}
			// First ref wins; arbitrary but stable per Update call.
			if _, ok := out[g.GetId()]; !ok {
				out[g.GetId()] = resolvedGroupRef{ref, g}
			}
		}
		return out, true
	}

	planSet, ok := resolveSet(planRefs, false)
	if !ok {
		return
	}
	stateSet, ok := resolveSet(stateRefs, true)
	if !ok {
		return
	}

	namedDiffs := r.namedDiffs(ctx, plan, state, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	tag := plan.Name.ValueString()

	// Remove the tag from groups no longer in the plan.
	for id, rr := range stateSet {
		if _, ok := planSet[id]; !ok {
			if err := r.setGroupTag(ctx, rr.g, tag, false); err != nil {
				resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to remove tag from group %s %q: %v", rr.ref.field, rr.ref.value, err))
			}
		}
	}
	// Add the tag to groups newly in the plan.
	for id, rr := range planSet {
		if _, ok := stateSet[id]; !ok {
			if err := r.setGroupTag(ctx, rr.g, tag, true); err != nil {
				resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to assign tag to group %s %q: %v", rr.ref.field, rr.ref.value, err))
			}
		}
	}
	for _, d := range namedDiffs {
		for _, t := range d.remove {
			if err := d.kind.setTag(ctx, t, tag, false); err != nil {
				resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to remove tag from %s %q: %v", d.kind.noun, t.name, err))
			}
		}
		// setTag is a no-op for a target that already has the tag.
		for _, t := range d.add {
			if err := d.kind.setTag(ctx, t, tag, true); err != nil {
				resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to assign tag to %s %q: %v", d.kind.noun, t.name, err))
			}
		}
	}
	if resp.Diagnostics.HasError() {
		// Some writes may have landed. Keep every name from plan and prior state,
		// so the next Read checks each target and keeps only those with the tag.
		// Recording only the prior state would leave a target that just gained
		// the tag unmanaged.
		partial := plan
		partial.GroupNames = unionSets(ctx, plan.GroupNames, state.GroupNames, &resp.Diagnostics)
		partial.GroupIdpIds = unionSets(ctx, plan.GroupIdpIds, state.GroupIdpIds, &resp.Diagnostics)
		for _, k := range r.namedKinds() {
			*k.attr(&partial) = unionSets(ctx, *k.attr(&plan), *k.attr(&state), &resp.Diagnostics)
		}
		resp.Diagnostics.Append(resp.Identity.Set(ctx, TagIdentityModel{Name: plan.Name})...)
		resp.Diagnostics.Append(resp.State.Set(ctx, &partial)...)
		return
	}

	resp.Diagnostics.Append(resp.Identity.Set(ctx, TagIdentityModel{Name: plan.Name})...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *TagResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data TagResourceModel

	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Unassign the tag from its groups before deleting it so groups aren't
	// left referencing a tag that no longer exists.
	refs := modelGroupRefs(ctx, data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	tag := data.Name.ValueString()
	for _, ref := range refs {
		g, err := r.resolveGroup(ctx, ref)
		if errors.Is(err, errNotFound) {
			// Group is already gone; nothing to unassign.
			continue
		}
		if err != nil {
			resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to resolve group %s %q: %v", ref.field, ref.value, err))
			return
		}
		if err := r.setGroupTag(ctx, g, tag, false); err != nil {
			resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to remove tag from group %s %q: %v", ref.field, ref.value, err))
			return
		}
	}

	// DeleteTag also removes the tag from every department and cost center.
	_, err := r.client.DeleteTag(ctx, apipb.DeleteTagRequest_builder{
		Tag: proto.String(tag),
	}.Build())
	if err != nil && !isDeleteNoOp(err) {
		resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to delete tag: %v", err))
		return
	}
}

func (r *TagResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("name"), req, resp)
}

func (r *TagResource) IdentitySchema(ctx context.Context, req resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = identityschema.Schema{
		Attributes: map[string]identityschema.Attribute{
			"name": identityschema.StringAttribute{
				RequiredForImport: true,
			},
		},
	}
}

func (r *TagResource) ListResourceConfigSchema(ctx context.Context, req list.ListResourceSchemaRequest, resp *list.ListResourceSchemaResponse) {
	resp.Schema = listschema.Schema{
		Description: "List all tags in the Workshop instance.",
		Attributes:  map[string]listschema.Attribute{},
	}
}

func (r *TagResource) List(ctx context.Context, req list.ListRequest, stream *list.ListResultsStream) {
	stream.Results = func(push func(list.ListResult) bool) {
		tags, err := collectPages(func(page int) ([]*apipb.TagStats, bool, error) {
			ret, err := r.client.ListTags(ctx, apipb.ListTagsRequest_builder{
				PageSize: proto.Uint32(uint32(listPageSize)),
				Page:     proto.Uint32(uint32(page)),
			}.Build())
			if err != nil {
				return nil, false, err
			}
			tags, more := listTagsPage(ret)
			return tags, more, nil
		}, func(tag *apipb.TagStats) string {
			return tag.GetTag()
		})
		if err != nil {
			result := req.NewListResult(ctx)
			result.Diagnostics.AddError("Client Error", "Failed to list tags: "+err.Error())
			push(result)
			return
		}

		for _, tagStats := range tags {
			tagName := tagStats.GetTag()
			result := req.NewListResult(ctx)
			result.DisplayName = tagName

			result.Diagnostics.Append(result.Identity.Set(ctx, TagIdentityModel{
				Name: types.StringValue(tagName),
			})...)

			if req.IncludeResource {
				result.Diagnostics.Append(result.Resource.Set(ctx, TagResourceModel{
					Name:            types.StringValue(tagName),
					GroupNames:      types.SetNull(types.StringType),
					GroupIdpIds:     types.SetNull(types.StringType),
					DepartmentNames: types.SetNull(types.StringType),
					CostCenterNames: types.SetNull(types.StringType),
				})...)
			}

			if !push(result) {
				return
			}
		}
	}
}
