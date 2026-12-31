// Copyright 2026 North Pole Security, Inc.
package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	svcpb "buf.build/gen/go/northpolesec/workshop-api/grpc/go/workshop/v1/workshopv1grpc"
	apipb "buf.build/gen/go/northpolesec/workshop-api/protocolbuffers/go/workshop/v1"
)

var _ resource.Resource = &AISessionSettingsResource{}
var _ resource.ResourceWithConfigure = &AISessionSettingsResource{}
var _ resource.ResourceWithImportState = &AISessionSettingsResource{}
var _ resource.ResourceWithIdentity = &AISessionSettingsResource{}

func NewAISessionSettingsResource() resource.Resource {
	return &AISessionSettingsResource{}
}

type AISessionSettingsResource struct {
	client svcpb.WorkshopServiceClient
}

type AISessionSettingsIdentityModel struct {
	Id types.String `tfsdk:"id"`
}

type AISessionSettingsResourceModel struct {
	TextEnabled    types.Bool `tfsdk:"text_enabled"`
	TaggingEnabled types.Bool `tfsdk:"tagging_enabled"`
}

func (r *AISessionSettingsResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_workshop_settings_ai_session"
}

func (r *AISessionSettingsResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "The nps_workshop_settings_ai_session resource manages the AI session settings for Workshop. This is a singleton resource - one per tenant. An attribute that is not configured keeps its value in Workshop. Destroying the resource removes it from state without modifying the server.",
		MarkdownDescription: "The `nps_workshop_settings_ai_session` resource manages the AI session settings for Workshop. This is a singleton resource - one per tenant. An attribute that is not configured keeps its value in Workshop. Destroying the resource removes it from state without modifying the server.",

		Attributes: map[string]schema.Attribute{
			"text_enabled": schema.BoolAttribute{
				Description:         "Whether AI session scans may collect prompt and command text. If false, Workshop refuses truncated and full scans and does not deliver queued ones.",
				MarkdownDescription: "Whether AI session scans may collect prompt and command text. If false, Workshop refuses truncated and full scans and does not deliver queued ones.",
				Optional:            true,
				Computed:            true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},
			"tagging_enabled": schema.BoolAttribute{
				Description:         "Whether hosts tag processes started from AI coding agent sessions. Null if the Workshop version does not support this setting.",
				MarkdownDescription: "Whether hosts tag processes started from AI coding agent sessions. Null if the Workshop version does not support this setting.",
				Optional:            true,
				Computed:            true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},
		},
	}
}

func (r *AISessionSettingsResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *AISessionSettingsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data AISessionSettingsResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	b := apipb.UpdateAISessionSettingsRequest_builder{
		TextEnabled: tfBoolToPtr(data.TextEnabled),
		Tagging:     tfBoolToAISessionTagging(data.TaggingEnabled),
	}
	if _, err := r.client.UpdateAISessionSettings(ctx, b.Build()); err != nil {
		resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to update AI session settings: %v", err))
		return
	}

	final, ok := r.fetchAISessionSettings(ctx, &resp.Diagnostics)
	if !ok {
		return
	}
	// Return without state on an error: state would taint the resource, and
	// the next apply would replace it instead of creating it.
	checkAISessionTaggingSupported(data, final, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	tflog.Info(ctx, "Created AI session settings resource")

	resp.Diagnostics.Append(resp.Identity.Set(ctx, AISessionSettingsIdentityModel{Id: types.StringValue("ai_session_settings")})...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// fetchAISessionSettings reads the server values for state. After a write they
// can differ from the plan, because an attribute that is not configured keeps
// its server value.
func (r *AISessionSettingsResource) fetchAISessionSettings(ctx context.Context, diags *diag.Diagnostics) (AISessionSettingsResourceModel, bool) {
	ret, err := r.client.GetAISessionSettings(ctx, &apipb.GetAISessionSettingsRequest{})
	if err != nil {
		diags.AddError("Client Error", fmt.Sprintf("Failed to get AI session settings: %v", err))
		return AISessionSettingsResourceModel{}, false
	}
	return AISessionSettingsResourceModel{
		TextEnabled:    boolPtrToTF(ret.TextEnabled),
		TaggingEnabled: aiSessionTaggingToTF(ret.GetTagging()),
	}, true
}

func (r *AISessionSettingsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	data, ok := r.fetchAISessionSettings(ctx, &resp.Diagnostics)
	if !ok {
		return
	}

	resp.Diagnostics.Append(resp.Identity.Set(ctx, AISessionSettingsIdentityModel{Id: types.StringValue("ai_session_settings")})...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AISessionSettingsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state AISessionSettingsResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Send only the settings that changed. Workshop leaves the others as they are.
	b := apipb.UpdateAISessionSettingsRequest_builder{}
	if !plan.TextEnabled.Equal(state.TextEnabled) {
		b.TextEnabled = tfBoolToPtr(plan.TextEnabled)
	}
	if !plan.TaggingEnabled.Equal(state.TaggingEnabled) {
		b.Tagging = tfBoolToAISessionTagging(plan.TaggingEnabled)
	}

	if b.TextEnabled != nil || b.Tagging != nil {
		if _, err := r.client.UpdateAISessionSettings(ctx, b.Build()); err != nil {
			resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to update AI session settings: %v", err))
			return
		}
		tflog.Info(ctx, "Updated AI session settings")
	}

	final, ok := r.fetchAISessionSettings(ctx, &resp.Diagnostics)
	if !ok {
		return
	}
	// Save state even if tagging is unsupported, because the same write can
	// have changed text_enabled.
	checkAISessionTaggingSupported(plan, final, &resp.Diagnostics)

	resp.Diagnostics.Append(resp.Identity.Set(ctx, AISessionSettingsIdentityModel{Id: types.StringValue("ai_session_settings")})...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

func (r *AISessionSettingsResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	// Singleton: removing the resource from Terraform state does not modify
	// the server-side configuration.
	tflog.Info(ctx, "Removed AI session settings from Terraform state (server-side configuration unchanged)")
}

func (r *AISessionSettingsResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.Set(ctx, &AISessionSettingsResourceModel{})...)
}

func (r *AISessionSettingsResource) IdentitySchema(ctx context.Context, req resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = identityschema.Schema{
		Attributes: map[string]identityschema.Attribute{
			"id": identityschema.StringAttribute{
				RequiredForImport: true,
			},
		},
	}
}

func tfBoolToAISessionTagging(v types.Bool) *apipb.AISessionTagging {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	if v.ValueBool() {
		return apipb.AISessionTagging_AI_SESSION_TAGGING_ON.Enum()
	}
	return apipb.AISessionTagging_AI_SESSION_TAGGING_OFF.Enum()
}

// aiSessionTaggingToTF maps UNSPECIFIED to null: a Workshop version without
// the tagging setting returns it, and that does not mean tagging is off.
func aiSessionTaggingToTF(t apipb.AISessionTagging) types.Bool {
	switch t {
	case apipb.AISessionTagging_AI_SESSION_TAGGING_ON:
		return types.BoolValue(true)
	case apipb.AISessionTagging_AI_SESSION_TAGGING_OFF:
		return types.BoolValue(false)
	default:
		return types.BoolNull()
	}
}

// checkAISessionTaggingSupported adds an error if the plan sets tagging_enabled
// but the server reports no value for it after the write.
func checkAISessionTaggingSupported(plan, server AISessionSettingsResourceModel, diags *diag.Diagnostics) {
	if tfBoolToPtr(plan.TaggingEnabled) != nil && server.TaggingEnabled.IsNull() {
		diags.AddAttributeError(
			path.Root("tagging_enabled"),
			"Workshop Upgrade Required",
			"This Workshop version does not support tagging_enabled. Upgrade Workshop, or remove tagging_enabled from the configuration.",
		)
	}
}
