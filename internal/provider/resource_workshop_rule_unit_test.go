// Copyright 2026 North Pole Security, Inc.
package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/list"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/grpc"

	svcpb "buf.build/gen/go/northpolesec/workshop-api/grpc/go/workshop/v1/workshopv1grpc"
	apipb "buf.build/gen/go/northpolesec/workshop-api/protocolbuffers/go/workshop/v1"
)

type ruleLabelClient struct {
	svcpb.WorkshopServiceClient
	rule *apipb.Rule
}

func (f *ruleLabelClient) ListRules(context.Context, *apipb.ListRulesRequest, ...grpc.CallOption) (*apipb.ListRulesResponse, error) {
	return apipb.ListRulesResponse_builder{Rules: []*apipb.Rule{f.rule}}.Build(), nil
}

func TestRuleButtonLabelRoundTrip(t *testing.T) {
	for _, label := range []string{"Request access", ""} {
		t.Run(label, func(t *testing.T) {
			ctx := t.Context()
			model := RuleResourceModel{
				Identifier:             types.StringValue("platform:com.apple.yes"),
				RuleType:               types.StringValue("SIGNINGID"),
				Policy:                 types.StringValue("BLOCKLIST"),
				Tag:                    types.StringValue("global"),
				EventDetailButtonLabel: emptyStringToNull(label),
			}
			rule := buildCreateRuleRequest(model).GetRule()
			if got := rule.GetEventDetailButtonLabel(); got != label {
				t.Errorf("API button label = %q, want %q", got, label)
			}
			rule.SetRuleId("rule-id")
			r := &RuleResource{client: &ruleLabelClient{rule: rule}}
			var s resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &s)
			var identity resource.IdentitySchemaResponse
			r.IdentitySchema(ctx, resource.IdentitySchemaRequest{}, &identity)
			prior := tfsdk.State{Schema: s.Schema}
			model.EventDetailButtonLabel = types.StringValue("Old label")
			if diags := prior.Set(ctx, model); diags.HasError() {
				t.Fatal(diags)
			}
			resp := resource.ReadResponse{
				State:    tfsdk.State{Schema: s.Schema},
				Identity: &tfsdk.ResourceIdentity{Schema: identity.IdentitySchema},
			}
			r.Read(ctx, resource.ReadRequest{State: prior}, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}
			var out RuleResourceModel
			if diags := resp.State.Get(ctx, &out); diags.HasError() {
				t.Fatal(diags)
			}
			if want := emptyStringToNull(label); !out.EventDetailButtonLabel.Equal(want) {
				t.Errorf("refreshed button label = %v, want %v", out.EventDetailButtonLabel, want)
			}
			var stream list.ListResultsStream
			r.List(ctx, list.ListRequest{
				IncludeResource:        true,
				ResourceSchema:         s.Schema,
				ResourceIdentitySchema: identity.IdentitySchema,
			}, &stream)
			count := 0
			for result := range stream.Results {
				count++
				if result.Diagnostics.HasError() {
					t.Fatal(result.Diagnostics)
				}
				if diags := result.Resource.Get(ctx, &out); diags.HasError() {
					t.Fatal(diags)
				}
				if want := emptyStringToNull(label); !out.EventDetailButtonLabel.Equal(want) {
					t.Errorf("listed button label = %v, want %v", out.EventDetailButtonLabel, want)
				}
			}
			if count != 1 {
				t.Fatalf("listed %d rules, want 1", count)
			}
		})
	}
}

func TestRuleButtonLabelLength(t *testing.T) {
	ctx := t.Context()
	var resp resource.SchemaResponse
	(&RuleResource{}).Schema(ctx, resource.SchemaRequest{}, &resp)
	attr := resp.Schema.Attributes["event_detail_button_label"].(schema.StringAttribute)
	for _, tc := range []struct {
		label     string
		wantError bool
	}{
		{strings.Repeat("a", 48), false},
		{strings.Repeat("a", 49), true},
		{"", true},
		{strings.Repeat("é", 48), false},
		{strings.Repeat("é", 49), true},
	} {
		var result validator.StringResponse
		for _, v := range attr.Validators {
			v.ValidateString(ctx, validator.StringRequest{ConfigValue: types.StringValue(tc.label)}, &result)
		}
		if got := result.Diagnostics.HasError(); got != tc.wantError {
			t.Errorf("button label %q validation error = %v, want %v", tc.label, got, tc.wantError)
		}
	}
}
