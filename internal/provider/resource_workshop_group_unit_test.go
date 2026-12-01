// Copyright 2026 North Pole Security, Inc.
package provider

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	svcpb "buf.build/gen/go/northpolesec/workshop-api/grpc/go/workshop/v1/workshopv1grpc"
	apipb "buf.build/gen/go/northpolesec/workshop-api/protocolbuffers/go/workshop/v1"
)

// fakeDirectoryClient keeps groups, users and memberships in memory, the way
// Workshop does, so a Terraform run against it shows whether plans converge.
type fakeDirectoryClient struct {
	svcpb.WorkshopServiceClient

	mu      sync.Mutex
	nextID  int
	users   map[string]string // username -> user ID
	groups  map[string]*apipb.Group
	members map[string]map[string]bool // group ID -> user IDs
}

func newFakeDirectoryClient(usernames ...string) *fakeDirectoryClient {
	f := &fakeDirectoryClient{users: map[string]string{}, groups: map[string]*apipb.Group{}, members: map[string]map[string]bool{}}
	for _, u := range usernames {
		f.users[u] = "user-" + u
	}
	return f
}

// filterValue reads the value of a `field = "value"` filter.
func filterValue(filter, field string) string {
	v, _ := strconv.Unquote(strings.TrimPrefix(filter, field+" = "))
	return v
}

func (f *fakeDirectoryClient) ListUsers(_ context.Context, in *apipb.ListUsersRequest, _ ...grpc.CallOption) (*apipb.ListUsersResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := filterValue(in.GetFilter(), "username")
	var users []*apipb.User
	if id, ok := f.users[name]; ok {
		users = append(users, apipb.User_builder{Id: id, Username: name}.Build())
	}
	return apipb.ListUsersResponse_builder{Users: users}.Build(), nil
}

func (f *fakeDirectoryClient) ListGroups(_ context.Context, in *apipb.ListGroupsRequest, _ ...grpc.CallOption) (*apipb.ListGroupsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var groups []*apipb.Group
	if g, ok := f.groups[filterValue(in.GetFilter(), "id")]; ok {
		groups = append(groups, proto.CloneOf(g))
	}
	return apipb.ListGroupsResponse_builder{Groups: groups}.Build(), nil
}

func (f *fakeDirectoryClient) CreateGroup(_ context.Context, in *apipb.CreateGroupRequest, _ ...grpc.CallOption) (*apipb.CreateGroupResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	id := fmt.Sprintf("group-%d", f.nextID)
	f.groups[id] = apipb.Group_builder{
		Id:          id,
		Name:        in.GetName(),
		Description: in.GetDescription(),
		Tags:        in.GetTags(),
		Type:        apipb.DirectoryType_DIRECTORY_TYPE_LOCAL,
	}.Build()
	f.members[id] = map[string]bool{}
	return apipb.CreateGroupResponse_builder{Id: proto.String(id)}.Build(), nil
}

func (f *fakeDirectoryClient) UpdateGroup(_ context.Context, in *apipb.UpdateGroupRequest, _ ...grpc.CallOption) (*apipb.UpdateGroupResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g, ok := f.groups[in.GetId()]
	if !ok {
		return nil, status.Error(codes.NotFound, "record not found")
	}
	g.SetName(in.GetName())
	g.SetDescription(in.GetDescription())
	g.SetTags(in.GetTags())
	return &apipb.UpdateGroupResponse{}, nil
}

func (f *fakeDirectoryClient) DeleteGroup(_ context.Context, in *apipb.DeleteGroupRequest, _ ...grpc.CallOption) (*apipb.DeleteGroupResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.groups[in.GetId()]; !ok {
		return nil, status.Error(codes.NotFound, "record not found")
	}
	delete(f.groups, in.GetId())
	delete(f.members, in.GetId())
	return &apipb.DeleteGroupResponse{}, nil
}

func (f *fakeDirectoryClient) AddUserToGroup(_ context.Context, in *apipb.AddUserToGroupRequest, _ ...grpc.CallOption) (*apipb.AddUserToGroupResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.members[in.GetGroupId()][in.GetUserId()] = true
	return &apipb.AddUserToGroupResponse{}, nil
}

func (f *fakeDirectoryClient) RemoveUserFromGroup(_ context.Context, in *apipb.RemoveUserFromGroupRequest, _ ...grpc.CallOption) (*apipb.RemoveUserFromGroupResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.members[in.GetGroupId()], in.GetUserId())
	return &apipb.RemoveUserFromGroupResponse{}, nil
}

// ListGroupMembers pages from zero, as Workshop does.
func (f *fakeDirectoryClient) ListGroupMembers(_ context.Context, in *apipb.ListGroupMembersRequest, _ ...grpc.CallOption) (*apipb.ListGroupMembersResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var users []*apipb.User
	for _, name := range slices.Sorted(maps.Keys(f.users)) {
		if f.members[in.GetGroupId()][f.users[name]] {
			users = append(users, apipb.User_builder{Id: f.users[name], Username: name}.Build())
		}
	}
	start := min(int(in.GetPage()*in.GetPageSize()), len(users))
	end := min(start+int(in.GetPageSize()), len(users))
	return apipb.ListGroupMembersResponse_builder{Members: users[start:end], More: proto.Bool(end < len(users))}.Build(), nil
}

// memberNames returns the sorted usernames in the only group.
func (f *fakeDirectoryClient) memberNames() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var names []string
	for _, ids := range f.members {
		for name, id := range f.users {
			if ids[id] {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return names
}

// fakeClientProvider is the real provider with a fake Workshop client in
// place of the gRPC connection.
type fakeClientProvider struct {
	*NPSProvider
	client svcpb.WorkshopServiceClient
}

func (p *fakeClientProvider) Configure(_ context.Context, _ provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	data := &NPSProviderResourceData{Client: p.client, TagOrderMaxSize: defaultTagOrderMaxSize}
	resp.ResourceData = data
	resp.ListResourceData = data
}

func testGroupConfig(name, description, tags, members string) string {
	return fmt.Sprintf(`
resource "nps_workshop_group" "exceptions" {
  name        = %q
  description = %q
  tags        = %s
  members     = %s
}
`, name, description, tags, members)
}

func checkFakeTags(f *fakeDirectoryClient, groupID string, want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if got := slices.Sorted(slices.Values(f.groups[groupID].GetTags())); !slices.Equal(got, want) {
			return fmt.Errorf("Workshop group tags = %v, want %v", got, want)
		}
		return nil
	}
}

func checkFakeMembers(f *fakeDirectoryClient, want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if got := f.memberNames(); !slices.Equal(got, want) {
			return fmt.Errorf("Workshop group members = %v, want %v", got, want)
		}
		return nil
	}
}

// Each step also fails if the plan after apply is not empty, which proves
// that create and update converge.
func TestGroupResourceConverges(t *testing.T) {
	fake := newFakeDirectoryClient("alice", "bob", "carol")
	const addr = "nps_workshop_group.exceptions"

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: map[string]func() (tfprotov6.ProviderServer, error){
			"nps": providerserver.NewProtocol6WithError(&fakeClientProvider{NPSProvider: &NPSProvider{version: "test"}, client: fake}),
		},
		CheckDestroy: func(*terraform.State) error {
			if len(fake.groups) != 0 {
				return fmt.Errorf("%d groups remain after destroy", len(fake.groups))
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: testGroupConfig("exceptions", "Users outside the IdP groups", `["dev"]`, `["alice", "bob"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "id", "group-1"),
					resource.TestCheckResourceAttr(addr, "name", "exceptions"),
					resource.TestCheckResourceAttr(addr, "description", "Users outside the IdP groups"),
					resource.TestCheckTypeSetElemAttr(addr, "tags.*", "dev"),
					checkFakeMembers(fake, "alice", "bob"),
				),
			},
			{
				Config: testGroupConfig("exceptions-renamed", "Renamed", `["dev", "prod"]`, `["bob", "carol"]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "id", "group-1"),
					resource.TestCheckResourceAttr(addr, "name", "exceptions-renamed"),
					resource.TestCheckResourceAttr(addr, "description", "Renamed"),
					resource.TestCheckResourceAttr(addr, "tags.#", "2"),
					checkFakeMembers(fake, "bob", "carol"),
				),
			},
			{
				// An empty set removes every member and stays empty, not null.
				Config: testGroupConfig("exceptions-renamed", "Renamed", `["dev", "prod"]`, `[]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(addr, "members.#", "0"),
					checkFakeMembers(fake),
				),
			},
			{
				// With tags and members omitted (null), a tag and a member
				// added outside Terraform survive the apply.
				PreConfig: func() {
					fake.mu.Lock()
					defer fake.mu.Unlock()
					g := fake.groups["group-1"]
					g.SetTags(append(g.GetTags(), "ops"))
					fake.members["group-1"][fake.users["alice"]] = true
				},
				Config: testGroupConfig("exceptions-renamed", "Renamed", `null`, `null`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(addr, "members"),
					checkFakeTags(fake, "group-1", "dev", "ops", "prod"),
					checkFakeMembers(fake, "alice"),
				),
			},
			{
				Config:      testGroupConfig("exceptions-renamed", "Renamed", `["dev", "prod"]`, `["bob", "nobody"]`),
				ExpectError: regexp.MustCompile(`No Workshop user has the username "nobody"`),
			},
		},
	})
}
