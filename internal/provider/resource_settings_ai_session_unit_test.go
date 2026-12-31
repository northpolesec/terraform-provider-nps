// Copyright 2026 North Pole Security, Inc.
package provider

import (
	"context"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	svcpb "buf.build/gen/go/northpolesec/workshop-api/grpc/go/workshop/v1/workshopv1grpc"
	apipb "buf.build/gen/go/northpolesec/workshop-api/protocolbuffers/go/workshop/v1"
)

type fakeAISessionSettingsClient struct {
	svcpb.WorkshopServiceClient
	text      bool
	tagging   apipb.AISessionTagging
	lastWrite *apipb.UpdateAISessionSettingsRequest
}

func (f *fakeAISessionSettingsClient) GetAISessionSettings(context.Context, *apipb.GetAISessionSettingsRequest, ...grpc.CallOption) (*apipb.GetAISessionSettingsResponse, error) {
	return apipb.GetAISessionSettingsResponse_builder{TextEnabled: proto.Bool(f.text), Tagging: f.tagging.Enum()}.Build(), nil
}

func (f *fakeAISessionSettingsClient) UpdateAISessionSettings(_ context.Context, in *apipb.UpdateAISessionSettingsRequest, _ ...grpc.CallOption) (*apipb.UpdateAISessionSettingsResponse, error) {
	f.lastWrite = proto.CloneOf(in)
	if in.HasTextEnabled() {
		f.text = in.GetTextEnabled()
	}
	if in.GetTagging() != apipb.AISessionTagging_AI_SESSION_TAGGING_UNSPECIFIED {
		f.tagging = in.GetTagging()
	}
	return &apipb.UpdateAISessionSettingsResponse{}, nil
}

func TestAISessionSettingsRoundTrip(t *testing.T) {
	const address = "nps_workshop_settings_ai_session.test"
	on := apipb.AISessionTagging_AI_SESSION_TAGGING_ON
	off := apipb.AISessionTagging_AI_SESSION_TAGGING_OFF
	fake := &fakeAISessionSettingsClient{tagging: on}

	// step applies attrs, then checks the request that Workshop got (nil for
	// none) and the resulting values in state and on the server. The test
	// framework also fails a step whose second plan is not empty.
	step := func(attrs string, wantWrite *apipb.UpdateAISessionSettingsRequest, wantText bool, wantTagging apipb.AISessionTagging) resource.TestStep {
		return resource.TestStep{
			PreConfig: func() { fake.lastWrite = nil },
			Config:    fmt.Sprintf("resource %q %q {\n%s\n}\n", "nps_workshop_settings_ai_session", "test", attrs),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(address, "text_enabled", fmt.Sprint(wantText)),
				resource.TestCheckResourceAttr(address, "tagging_enabled", fmt.Sprint(wantTagging == on)),
				func(*terraform.State) error {
					if !proto.Equal(fake.lastWrite, wantWrite) {
						return fmt.Errorf("Workshop got update {%v}, want {%v}", fake.lastWrite, wantWrite)
					}
					if fake.text != wantText || fake.tagging != wantTagging {
						return fmt.Errorf("Workshop has text %v and tagging %v, want %v and %v", fake.text, fake.tagging, wantText, wantTagging)
					}
					return nil
				},
			),
		}
	}
	update := func(text *bool, tagging *apipb.AISessionTagging) *apipb.UpdateAISessionSettingsRequest {
		return apipb.UpdateAISessionSettingsRequest_builder{TextEnabled: text, Tagging: tagging}.Build()
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: map[string]func() (tfprotov6.ProviderServer, error){
			"nps": providerserver.NewProtocol6WithError(&fakeClientProvider{NPSProvider: &NPSProvider{version: "test"}, client: fake}),
		},
		Steps: []resource.TestStep{
			step("text_enabled = true\ntagging_enabled = true", update(proto.Bool(true), on.Enum()), true, on),
			step("text_enabled = true\ntagging_enabled = false", update(nil, off.Enum()), true, off),
			{
				ResourceName:                         address,
				ImportState:                          true,
				ImportStateId:                        "ai_session_settings",
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "text_enabled",
			},
			// Removing an attribute sends nothing and keeps the server value.
			step("text_enabled = true", nil, true, off),
			step("text_enabled = false", update(proto.Bool(false), nil), false, off),
			step("tagging_enabled = true", update(nil, on.Enum()), false, on),
		},
	})
}
