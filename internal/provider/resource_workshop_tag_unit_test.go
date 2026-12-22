// Copyright 2026 North Pole Security, Inc.
package provider

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	tfresource "github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"google.golang.org/grpc"

	svcpb "buf.build/gen/go/northpolesec/workshop-api/grpc/go/workshop/v1/workshopv1grpc"
	apipb "buf.build/gen/go/northpolesec/workshop-api/protocolbuffers/go/workshop/v1"
)

type fakeTagClient struct {
	svcpb.WorkshopServiceClient

	renameErr error
	deleteErr error

	renameCalls   int
	deleteCalls   int
	createCalls   int
	lastRenameReq *apipb.RenameTagRequest
}

func (f *fakeTagClient) RenameTag(ctx context.Context, in *apipb.RenameTagRequest, _ ...grpc.CallOption) (*apipb.RenameTagResponse, error) {
	f.renameCalls++
	f.lastRenameReq = in
	if f.renameErr != nil {
		return nil, f.renameErr
	}
	return apipb.RenameTagResponse_builder{}.Build(), nil
}

func (f *fakeTagClient) DeleteTag(ctx context.Context, in *apipb.DeleteTagRequest, _ ...grpc.CallOption) (*apipb.DeleteTagResponse, error) {
	f.deleteCalls++
	if f.deleteErr != nil {
		return nil, f.deleteErr
	}
	return apipb.DeleteTagResponse_builder{}.Build(), nil
}

func (f *fakeTagClient) CreateTag(ctx context.Context, in *apipb.CreateTagRequest, _ ...grpc.CallOption) (*apipb.CreateTagResponse, error) {
	f.createCalls++
	return apipb.CreateTagResponse_builder{}.Build(), nil
}

// callTagUpdate drives TagResource.Update with the Plan/State/Identity the
// framework would normally pre-populate.
func callTagUpdate(t *testing.T, r *TagResource, plan, state TagResourceModel) *resource.UpdateResponse {
	t.Helper()
	req, resp := newTagUpdate(t, r, plan, state)
	r.Update(context.Background(), req, resp)
	return resp
}

func newTagUpdate(t *testing.T, r *TagResource, plan, state TagResourceModel) (resource.UpdateRequest, *resource.UpdateResponse) {
	t.Helper()
	ctx := context.Background()

	var sResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sResp)
	var iResp resource.IdentitySchemaResponse
	r.IdentitySchema(ctx, resource.IdentitySchemaRequest{}, &iResp)

	req := resource.UpdateRequest{
		Plan:  tfsdk.Plan{Schema: sResp.Schema},
		State: tfsdk.State{Schema: sResp.Schema},
	}
	if diags := req.Plan.Set(ctx, plan); diags.HasError() {
		t.Fatalf("failed to build plan: %v", diags)
	}
	if diags := req.State.Set(ctx, state); diags.HasError() {
		t.Fatalf("failed to build state: %v", diags)
	}
	resp := &resource.UpdateResponse{
		State:    tfsdk.State{Schema: sResp.Schema},
		Identity: &tfsdk.ResourceIdentity{Schema: iResp.IdentitySchema},
	}
	return req, resp
}

func testTagModel(name string) TagResourceModel {
	return TagResourceModel{
		Name:            types.StringValue(name),
		GroupNames:      types.SetNull(types.StringType),
		GroupIdpIds:     types.SetNull(types.StringType),
		DepartmentNames: types.SetNull(types.StringType),
		CostCenterNames: types.SetNull(types.StringType),
	}
}

// TestTagUpdateRenamesInPlace is the regression test for a name that used to be
// RequiresReplace: a rename destroyed the tag and recreated it, discarding
// every rule, sync setting and tag-order position attached to it. RenameTag
// preserves all of them.
func TestTagUpdateRenamesInPlace(t *testing.T) {
	fake := &fakeTagClient{}
	r := &TagResource{client: fake}

	resp := callTagUpdate(t, r, testTagModel("prod"), testTagModel("production"))
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", resp.Diagnostics)
	}
	if fake.renameCalls != 1 {
		t.Fatalf("RenameTag calls = %d, want 1", fake.renameCalls)
	}
	if got := fake.lastRenameReq; got.GetTag() != "production" || got.GetNewTag() != "prod" {
		t.Errorf("rename: got (%q -> %q), want (production -> prod)", got.GetTag(), got.GetNewTag())
	}
	if fake.deleteCalls != 0 || fake.createCalls != 0 {
		t.Errorf("a rename must not destroy and recreate the tag; got %d deletes, %d creates", fake.deleteCalls, fake.createCalls)
	}

	var final TagResourceModel
	if diags := resp.State.Get(context.Background(), &final); diags.HasError() {
		t.Fatalf("reading final state: %v", diags)
	}
	if final.Name.ValueString() != "prod" {
		t.Errorf("state name: got %q, want %q", final.Name.ValueString(), "prod")
	}

	var identity TagIdentityModel
	if diags := resp.Identity.Get(context.Background(), &identity); diags.HasError() {
		t.Fatalf("reading identity: %v", diags)
	}
	if identity.Name.ValueString() != "prod" {
		t.Errorf("identity name: got %q, want the new name", identity.Name.ValueString())
	}
}

// TestTagUpdateWithoutRenameSkipsRenameTag checks a group-only change does not
// call RenameTag.
func TestTagUpdateWithoutRenameSkipsRenameTag(t *testing.T) {
	fake := &fakeTagClient{}
	r := &TagResource{client: fake}

	resp := callTagUpdate(t, r, testTagModel("prod"), testTagModel("prod"))
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", resp.Diagnostics)
	}
	if fake.renameCalls != 0 {
		t.Errorf("RenameTag calls = %d, want 0", fake.renameCalls)
	}
}

func TestTagUpdateRenameErrorSurfacesDiagnostic(t *testing.T) {
	fake := &fakeTagClient{renameErr: errors.New("boom")}
	r := &TagResource{client: fake}

	resp := callTagUpdate(t, r, testTagModel("prod"), testTagModel("production"))
	if !resp.Diagnostics.HasError() {
		t.Error("expected an error diagnostic when RenameTag fails")
	}
	if fake.deleteCalls != 0 {
		t.Errorf("a failed rename must not delete the tag; got %d delete calls", fake.deleteCalls)
	}
}

// fakeNamedTagClient records each update under "<kind> <name>". With meet
// set, each ListDepartments call reads, then waits for a second concurrent
// call, or for meetTimeout, before it returns.
type fakeNamedTagClient struct {
	fakeTagClient

	mu          sync.Mutex
	departments map[string][]string
	costCenters map[string][]string
	updates     map[string][]string
	meet        chan struct{}

	failCostCenterUpdates bool
}

const meetTimeout = 200 * time.Millisecond

func (f *fakeNamedTagClient) meetOtherRead() {
	if f.meet == nil {
		return
	}
	select {
	case f.meet <- struct{}{}:
	case <-f.meet:
	case <-time.After(meetTimeout):
	}
}

func filterName(filter string) (string, error) {
	quoted, ok := strings.CutPrefix(filter, "name = ")
	if !ok {
		return "", fmt.Errorf("unexpected filter %q", filter)
	}
	return strconv.Unquote(quoted)
}

func (f *fakeNamedTagClient) record(kind string, targets map[string][]string, name string, tags []string) {
	if f.updates == nil {
		f.updates = map[string][]string{}
	}
	f.updates[kind+" "+name] = tags
	targets[name] = tags
}

func (f *fakeNamedTagClient) ListDepartments(ctx context.Context, in *apipb.ListDepartmentsRequest, _ ...grpc.CallOption) (*apipb.ListDepartmentsResponse, error) {
	name, err := filterName(in.GetFilter())
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	tags, ok := f.departments[name]
	f.mu.Unlock()
	f.meetOtherRead()
	if !ok {
		return apipb.ListDepartmentsResponse_builder{}.Build(), nil
	}
	return apipb.ListDepartmentsResponse_builder{
		Departments: []*apipb.Department{apipb.Department_builder{Name: name, Tags: tags}.Build()},
	}.Build(), nil
}

func (f *fakeNamedTagClient) ListCostCenters(ctx context.Context, in *apipb.ListCostCentersRequest, _ ...grpc.CallOption) (*apipb.ListCostCentersResponse, error) {
	name, err := filterName(in.GetFilter())
	if err != nil {
		return nil, err
	}
	tags, ok := f.costCenters[name]
	if !ok {
		return apipb.ListCostCentersResponse_builder{}.Build(), nil
	}
	return apipb.ListCostCentersResponse_builder{
		CostCenters: []*apipb.CostCenter{apipb.CostCenter_builder{Name: name, Tags: tags}.Build()},
	}.Build(), nil
}

func (f *fakeNamedTagClient) ListTags(ctx context.Context, in *apipb.ListTagsRequest, _ ...grpc.CallOption) (*apipb.ListTagsResponse, error) {
	return apipb.ListTagsResponse_builder{
		Tags: []*apipb.TagStats{apipb.TagStats_builder{Tag: "prod"}.Build()},
	}.Build(), nil
}

func (f *fakeNamedTagClient) UpdateDepartmentTags(ctx context.Context, in *apipb.UpdateDepartmentTagsRequest, _ ...grpc.CallOption) (*apipb.UpdateDepartmentTagsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("department", f.departments, in.GetName(), in.GetTags())
	return apipb.UpdateDepartmentTagsResponse_builder{}.Build(), nil
}

func (f *fakeNamedTagClient) UpdateCostCenterTags(ctx context.Context, in *apipb.UpdateCostCenterTagsRequest, _ ...grpc.CallOption) (*apipb.UpdateCostCenterTagsResponse, error) {
	if f.failCostCenterUpdates {
		return nil, errors.New("update failed")
	}
	f.record("cost center", f.costCenters, in.GetName(), in.GetTags())
	return apipb.UpdateCostCenterTagsResponse_builder{}.Build(), nil
}

func nameSet(names ...string) types.Set {
	values := make([]attr.Value, 0, len(names))
	for _, n := range names {
		values = append(values, types.StringValue(n))
	}
	return types.SetValueMust(types.StringType, values)
}

// TestTagUpdateReconcilesNamedTargets checks that an update adds the tag to a
// new department or cost center while keeping its other tags, removes it from
// a dropped one while keeping its other tags, and leaves one that already has
// the tag alone. A department and a cost center share the name "Engineering"
// to catch a write to the wrong kind.
func TestTagUpdateReconcilesNamedTargets(t *testing.T) {
	fake := &fakeNamedTagClient{
		departments: map[string][]string{
			"Engineering": {"laptops"},
			"Sales":       {"prod", "crm"},
			"Finance":     {"prod"},
		},
		costCenters: map[string][]string{
			"Engineering": {"prod"},
			"CC-100":      {},
			"CC-200":      {"prod", "audit"},
		},
	}
	r := &TagResource{client: fake}

	plan := testTagModel("prod")
	plan.DepartmentNames = nameSet("Engineering", "Finance")
	plan.CostCenterNames = nameSet("CC-100")
	state := testTagModel("prod")
	state.DepartmentNames = nameSet("Sales", "Finance")
	state.CostCenterNames = nameSet("CC-200")

	resp := callTagUpdate(t, r, plan, state)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", resp.Diagnostics)
	}
	want := map[string][]string{
		"department Engineering": {"laptops", "prod"},
		"department Sales":       {"crm"},
		"cost center CC-100":     {"prod"},
		"cost center CC-200":     {"audit"},
	}
	if !reflect.DeepEqual(fake.updates, want) {
		t.Errorf("update calls: got %v, want %v", fake.updates, want)
	}
}

// TestTagUpdateMissingNamedTargetWritesNothing checks that a planned cost
// center with no users fails the update before the rename or any department
// or cost center change, including departments, which are resolved first.
func TestTagUpdateMissingNamedTargetWritesNothing(t *testing.T) {
	fake := &fakeNamedTagClient{
		departments: map[string][]string{"Engineering": {}, "Sales": {"production"}},
		costCenters: map[string][]string{"CC-100": {}, "CC-200": {"production"}},
	}
	r := &TagResource{client: fake}

	plan := testTagModel("prod")
	plan.DepartmentNames = nameSet("Engineering")
	plan.CostCenterNames = nameSet("CC-10O")
	state := testTagModel("production")
	state.DepartmentNames = nameSet("Sales")
	state.CostCenterNames = nameSet("CC-200")

	resp := callTagUpdate(t, r, plan, state)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected an error for a cost center that does not exist")
	}
	if fake.renameCalls != 0 {
		t.Errorf("RenameTag calls = %d, want 0", fake.renameCalls)
	}
	if len(fake.updates) != 0 {
		t.Errorf("nothing may change when one target fails to resolve; got %v", fake.updates)
	}
}

// TestTagUpdatesSharingATargetKeepBothTags checks that two tag resources that
// add their tag to the same department in parallel both keep it. The fake
// holds each department read until a second one arrives, so without a lock
// around each read and write, both writes start from the same tags.
func TestTagUpdatesSharingATargetKeepBothTags(t *testing.T) {
	fake := &fakeNamedTagClient{
		departments: map[string][]string{"Engineering": {"laptops"}},
		meet:        make(chan struct{}),
	}
	r := &TagResource{client: fake}

	var wg sync.WaitGroup
	var resps []*resource.UpdateResponse
	for _, tag := range []string{"prod", "dev"} {
		plan := testTagModel(tag)
		plan.DepartmentNames = nameSet("Engineering")
		req, resp := newTagUpdate(t, r, plan, testTagModel(tag))
		resps = append(resps, resp)
		wg.Go(func() { r.Update(t.Context(), req, resp) })
	}
	wg.Wait()

	for _, resp := range resps {
		if resp.Diagnostics.HasError() {
			t.Errorf("unexpected error diags: %v", resp.Diagnostics)
		}
	}
	got := slices.Sorted(slices.Values(fake.departments["Engineering"]))
	if want := []string{"dev", "laptops", "prod"}; !slices.Equal(got, want) {
		t.Errorf("Engineering tags: got %v, want %v", got, want)
	}
}

// TestTagReadDropsDriftedNamedTargets checks that Read keeps only the
// departments and cost centers that still exist and still carry the tag.
func TestTagReadDropsDriftedNamedTargets(t *testing.T) {
	ctx := context.Background()
	fake := &fakeNamedTagClient{
		departments: map[string][]string{
			"Engineering": {"prod"},
			"Sales":       {"crm"},
		},
		costCenters: map[string][]string{
			"CC-100": {"prod"},
			"CC-200": {},
		},
	}
	r := &TagResource{client: fake}

	state := testTagModel("prod")
	state.DepartmentNames = nameSet("Engineering", "Sales", "Gone")
	state.CostCenterNames = nameSet("CC-100", "CC-200", "CC-999")

	var sResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sResp)
	var iResp resource.IdentitySchemaResponse
	r.IdentitySchema(ctx, resource.IdentitySchemaRequest{}, &iResp)
	req := resource.ReadRequest{State: tfsdk.State{Schema: sResp.Schema}}
	if diags := req.State.Set(ctx, state); diags.HasError() {
		t.Fatalf("failed to build state: %v", diags)
	}
	resp := &resource.ReadResponse{
		State:    tfsdk.State{Schema: sResp.Schema},
		Identity: &tfsdk.ResourceIdentity{Schema: iResp.IdentitySchema},
	}
	r.Read(ctx, req, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error diags: %v", resp.Diagnostics)
	}

	var final TagResourceModel
	if diags := resp.State.Get(ctx, &final); diags.HasError() {
		t.Fatalf("reading final state: %v", diags)
	}
	if !final.DepartmentNames.Equal(nameSet("Engineering")) {
		t.Errorf("department_names: got %v, want [Engineering]", final.DepartmentNames)
	}
	if !final.CostCenterNames.Equal(nameSet("CC-100")) {
		t.Errorf("cost_center_names: got %v, want [CC-100]", final.CostCenterNames)
	}
}

// TestTagUpdatePartialFailureKeepsAllNames checks that when a cost center
// write fails after a rename and a department write land, state keeps the new
// name and lists the new department and the dropped ones, so a later Read and
// apply can manage them. RenameTag has no undo, so state on the old name would
// orphan the renamed tag.
func TestTagUpdatePartialFailureKeepsAllNames(t *testing.T) {
	ctx := context.Background()
	fake := &fakeNamedTagClient{
		departments:           map[string][]string{"Engineering": {}, "Sales": {"prod"}},
		costCenters:           map[string][]string{"CC-100": {}},
		failCostCenterUpdates: true,
	}
	r := &TagResource{client: fake}

	plan := testTagModel("prod")
	plan.DepartmentNames = nameSet("Engineering")
	plan.CostCenterNames = nameSet("CC-100")
	state := testTagModel("production")
	state.DepartmentNames = nameSet("Sales")

	resp := callTagUpdate(t, r, plan, state)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected an error from the failed cost center write")
	}
	if fake.renameCalls != 1 {
		t.Fatalf("RenameTag calls = %d, want 1", fake.renameCalls)
	}
	if !reflect.DeepEqual(fake.departments["Engineering"], []string{"prod"}) {
		t.Fatalf("Engineering tags: got %v, want [prod]", fake.departments["Engineering"])
	}

	var final TagResourceModel
	if diags := resp.State.Get(ctx, &final); diags.HasError() {
		t.Fatalf("reading final state: %v", diags)
	}
	if !final.DepartmentNames.Equal(nameSet("Engineering", "Sales")) {
		t.Errorf("department_names: got %v, want [Engineering Sales]", final.DepartmentNames)
	}
	if !final.CostCenterNames.Equal(nameSet("CC-100")) {
		t.Errorf("cost_center_names: got %v, want [CC-100]", final.CostCenterNames)
	}
	if final.Name.ValueString() != "prod" {
		t.Errorf("state name: got %q, want prod", final.Name.ValueString())
	}

	var identity TagIdentityModel
	if diags := resp.Identity.Get(ctx, &identity); diags.HasError() {
		t.Fatalf("reading identity: %v", diags)
	}
	if identity.Name.ValueString() != "prod" {
		t.Errorf("identity name: got %q, want prod", identity.Name.ValueString())
	}
}

// TestTagCreateRollbackKeepsStateWhenTagSurvives checks that a failed Create
// leaves no state when its rollback deletes the tag, and saves state when the
// delete fails, so the next apply replaces the tag instead of creating it again.
func TestTagCreateRollbackKeepsStateWhenTagSurvives(t *testing.T) {
	for _, tc := range []struct {
		name      string
		deleteErr error
		wantState bool
	}{
		{name: "tag deleted", wantState: false},
		{name: "delete fails", deleteErr: errors.New("unavailable"), wantState: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			fake := &fakeNamedTagClient{
				fakeTagClient:         fakeTagClient{deleteErr: tc.deleteErr},
				departments:           map[string][]string{"Engineering": {}},
				costCenters:           map[string][]string{"CC-100": {}},
				failCostCenterUpdates: true,
			}
			r := &TagResource{client: fake}

			plan := testTagModel("prod")
			plan.DepartmentNames = nameSet("Engineering")
			plan.CostCenterNames = nameSet("CC-100")

			var sResp resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &sResp)
			var iResp resource.IdentitySchemaResponse
			r.IdentitySchema(ctx, resource.IdentitySchemaRequest{}, &iResp)
			req := resource.CreateRequest{Plan: tfsdk.Plan{Schema: sResp.Schema}}
			if diags := req.Plan.Set(ctx, plan); diags.HasError() {
				t.Fatalf("failed to build plan: %v", diags)
			}
			resp := &resource.CreateResponse{
				State:    tfsdk.State{Schema: sResp.Schema},
				Identity: &tfsdk.ResourceIdentity{Schema: iResp.IdentitySchema},
			}
			r.Create(ctx, req, resp)

			if !resp.Diagnostics.HasError() {
				t.Fatal("expected the cost center failure to surface as an error")
			}
			if fake.deleteCalls != 1 {
				t.Fatalf("DeleteTag calls = %d, want 1", fake.deleteCalls)
			}
			if got := !resp.State.Raw.IsNull(); got != tc.wantState {
				t.Fatalf("state saved = %v, want %v", got, tc.wantState)
			}
			if !tc.wantState {
				return
			}
			var final TagResourceModel
			if diags := resp.State.Get(ctx, &final); diags.HasError() {
				t.Fatalf("reading final state: %v", diags)
			}
			if final.Name.ValueString() != "prod" || !final.DepartmentNames.Equal(nameSet("Engineering")) {
				t.Errorf("state: got name %q departments %v, want prod [Engineering]", final.Name.ValueString(), final.DepartmentNames)
			}
		})
	}
}

// fakeTagDirectoryClient serves the tags, groups, departments and cost centers
// that a tag import reads. An empty filter lists everything.
type fakeTagDirectoryClient struct {
	svcpb.WorkshopServiceClient

	tags        []string
	groups      []*apipb.Group
	departments map[string][]string
	costCenters map[string][]string
}

func (f *fakeTagDirectoryClient) ListTags(_ context.Context, in *apipb.ListTagsRequest, _ ...grpc.CallOption) (*apipb.ListTagsResponse, error) {
	var tags []*apipb.TagStats
	if name := filterValue(in.GetFilter(), "tag"); slices.Contains(f.tags, name) {
		tags = append(tags, apipb.TagStats_builder{Tag: name}.Build())
	}
	return apipb.ListTagsResponse_builder{Tags: tags}.Build(), nil
}

func (f *fakeTagDirectoryClient) ListGroups(_ context.Context, in *apipb.ListGroupsRequest, _ ...grpc.CallOption) (*apipb.ListGroupsResponse, error) {
	var groups []*apipb.Group
	for _, g := range f.groups {
		switch filter := in.GetFilter(); {
		case filter == "",
			strings.HasPrefix(filter, "name = ") && filterValue(filter, "name") == g.GetName(),
			strings.HasPrefix(filter, "idp_id = ") && filterValue(filter, "idp_id") == g.GetIdpId():
			groups = append(groups, g)
		}
	}
	return apipb.ListGroupsResponse_builder{Groups: groups}.Build(), nil
}

// namedTargets returns the targets that match a `name = "..."` filter, or all
// of them for an empty filter.
func namedTargets(targets map[string][]string, filter string) map[string][]string {
	if filter == "" {
		return targets
	}
	name := filterValue(filter, "name")
	if tags, ok := targets[name]; ok {
		return map[string][]string{name: tags}
	}
	return nil
}

func (f *fakeTagDirectoryClient) ListDepartments(_ context.Context, in *apipb.ListDepartmentsRequest, _ ...grpc.CallOption) (*apipb.ListDepartmentsResponse, error) {
	var out []*apipb.Department
	for name, tags := range namedTargets(f.departments, in.GetFilter()) {
		out = append(out, apipb.Department_builder{Name: name, Tags: tags}.Build())
	}
	return apipb.ListDepartmentsResponse_builder{Departments: out}.Build(), nil
}

func (f *fakeTagDirectoryClient) ListCostCenters(_ context.Context, in *apipb.ListCostCentersRequest, _ ...grpc.CallOption) (*apipb.ListCostCentersResponse, error) {
	var out []*apipb.CostCenter
	for name, tags := range namedTargets(f.costCenters, in.GetFilter()) {
		out = append(out, apipb.CostCenter_builder{Name: name, Tags: tags}.Build())
	}
	return apipb.ListCostCentersResponse_builder{CostCenters: out}.Build(), nil
}

// TestTagImportFindsExistingAssignments checks that importing a tag that
// Workshop already assigns to a group, a department and a cost center, with
// config that lists them, plans only the import and no update. The import
// step fails on any planned action other than a no-op import.
func TestTagImportFindsExistingAssignments(t *testing.T) {
	fake := &fakeTagDirectoryClient{
		tags: []string{"prod"},
		groups: []*apipb.Group{
			apipb.Group_builder{Id: "group-1", Name: "Engineering", IdpId: "idp-1", Tags: []string{"laptops", "prod"}}.Build(),
			apipb.Group_builder{Id: "group-2", Name: "Sales", IdpId: "idp-2", Tags: []string{"laptops"}}.Build(),
		},
		departments: map[string][]string{"Research": {"prod"}, "Finance": {}},
		costCenters: map[string][]string{"CC-100": {"audit", "prod"}, "CC-200": {"audit"}},
	}

	tfresource.UnitTest(t, tfresource.TestCase{
		ProtoV6ProviderFactories: map[string]func() (tfprotov6.ProviderServer, error){
			"nps": providerserver.NewProtocol6WithError(&fakeClientProvider{NPSProvider: &NPSProvider{version: "test"}, client: fake}),
		},
		Steps: []tfresource.TestStep{
			{
				ResourceName:    "nps_workshop_tag.prod",
				ImportState:     true,
				ImportStateKind: tfresource.ImportBlockWithID,
				ImportStateId:   "prod",
				Config: `
resource "nps_workshop_tag" "prod" {
  name              = "prod"
  group_names       = ["Engineering"]
  department_names  = ["Research"]
  cost_center_names = ["CC-100"]
}
`,
			},
		},
	})
}
