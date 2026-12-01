// Copyright 2026 North Pole Security, Inc.
package provider

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/list"
	listschema "github.com/hashicorp/terraform-plugin-framework/list/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/northpolesec/terraform-provider-nps/internal/utils"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	svcpb "buf.build/gen/go/northpolesec/workshop-api/grpc/go/workshop/v1/workshopv1grpc"
	apipb "buf.build/gen/go/northpolesec/workshop-api/protocolbuffers/go/workshop/v1"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &PackageRuleResource{}
var _ resource.ResourceWithConfigure = &PackageRuleResource{}
var _ resource.ResourceWithImportState = &PackageRuleResource{}
var _ resource.ResourceWithIdentity = &PackageRuleResource{}
var _ list.ListResource = &PackageRuleResource{}
var _ list.ListResourceWithConfigure = &PackageRuleResource{}

func NewPackageRuleResource() resource.Resource {
	return &PackageRuleResource{}
}

// packageSourcePrefix is stripped from PackageSource values in HCL: users
// write HOMEBREW, the proto says PACKAGE_SOURCE_HOMEBREW. The prefixed
// spellings are deprecated aliases during a compatibility window.
const packageSourcePrefix = "PACKAGE_SOURCE_"

// packageSourceAcceptedValues is the source validator list: both spellings of
// every PackageSource except BAZEL, which is reserved and not implemented.
func packageSourceAcceptedValues() []string {
	return slices.DeleteFunc(
		utils.ProtoEnumAcceptedValues(apipb.PackageSource(0).Descriptor(), packageSourcePrefix),
		func(s string) bool {
			return s == "BAZEL" || s == packageSourcePrefix+"BAZEL"
		},
	)
}

// packagePolicyAcceptedValues is rulePolicyValidValues minus SEATBELT, which
// package rules cannot carry (no seatbelt_policy field).
func packagePolicyAcceptedValues() []string {
	return slices.DeleteFunc(
		rulePolicyValidValues(),
		func(s string) bool { return s == "SEATBELT" },
	)
}

// PackageRuleResource defines the resource implementation.
type PackageRuleResource struct {
	client svcpb.WorkshopServiceClient
}

// PackageRuleIdentityModel describes the identity data model.
type PackageRuleIdentityModel struct {
	Id types.Int64 `tfsdk:"id"`
}

// PackageRuleResourceModel describes the resource data model.
type PackageRuleResourceModel struct {
	Tag           types.String `tfsdk:"tag"`
	Source        types.String `tfsdk:"source"`
	Name          types.String `tfsdk:"name"`
	Policy        types.String `tfsdk:"policy"`
	RuleType      types.String `tfsdk:"rule_type"`
	MinDate       types.String `tfsdk:"min_date"`
	MaxDate       types.String `tfsdk:"max_date"`
	VersionRegexp types.String `tfsdk:"version_regexp"`
	VersionCEL    types.String `tfsdk:"version_cel"`
	BinaryCEL     types.String `tfsdk:"binary_cel"`

	BlockReason            types.String `tfsdk:"block_reason"`
	CELExpr                types.String `tfsdk:"cel_expr"`
	CustomMsg              types.String `tfsdk:"custom_msg"`
	CustomURL              types.String `tfsdk:"custom_url"`
	EventDetailButtonLabel types.String `tfsdk:"event_detail_button_label"`

	Id types.Int64 `tfsdk:"id"`
}

func (r *PackageRuleResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_workshop_package_rule"
	// The rule ID (used as the identity) changes on every upsert, including
	// in-place updates, so the identity is mutable across the resource's life.
	resp.ResourceBehavior.MutableIdentity = true
}

func (r *PackageRuleResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "The nps_workshop_package_rule resource manages package rules. Package rules sync identifiers from the package catalog. You need the read:rules and write:rules permissions. Changing policy or other non-key fields updates the existing rule. Changing tag, name, or source replaces it. A tag change points the same package at a different host group. A name or source change points the rule at a different package. Deleting a package rule doesn't remove the execution rules it already generated. Those rules stay active on hosts until you remove them separately.",
		MarkdownDescription: "The `nps_workshop_package_rule` resource manages package rules.\n\nPackage rules sync identifiers from the package catalog.\n\nYou need the `read:rules` and `write:rules` permissions.\n\nChanging `policy` or other non-key fields updates the existing rule. Changing `tag`, `name`, or `source` replaces it. A `tag` change points the same package at a different host group. A `name` or `source` change points the rule at a different package. Deleting a package rule doesn't remove the execution rules it already generated. Those rules stay active on hosts until you remove them separately.",

		Attributes: map[string]schema.Attribute{
			"tag": schema.StringAttribute{
				Description:         "The tag for this package rule. The tag determines which hosts this rule will apply to. The tag must already exist in Workshop.",
				MarkdownDescription: "The tag for this package rule. The tag determines which hosts this rule will apply to. The tag must already exist in Workshop.",
				Required:            true,
				// Part of the natural key (tag, name, source). The upsert only
				// supersedes the old rule when the key matches, so changing the key
				// must replace rather than update in place.
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"source": schema.StringAttribute{
				Description:         "The package source. The possible values are: HOMEBREW, HOMEBREW_CASK, NPM, GITHUB, RUST, VSCODE, TERRAFORM_PLUGIN, URL, and NIX. BAZEL is reserved for future use and is not yet implemented. The PACKAGE_SOURCE_-prefixed spellings are deprecated aliases accepted for backwards compatibility.",
				MarkdownDescription: "The package source. The possible values are: `HOMEBREW`, `HOMEBREW_CASK`, `NPM`, `GITHUB`, `RUST`, `VSCODE`, `TERRAFORM_PLUGIN`, `URL`, and `NIX`. `BAZEL` is reserved for future use and is not yet implemented. The `PACKAGE_SOURCE_`-prefixed spellings are deprecated aliases accepted for backwards compatibility.",
				Required:            true,
				Validators: []validator.String{
					stringvalidator.OneOf(packageSourceAcceptedValues()...),
				},
				// Part of the natural key; see tag. enumForm must run before
				// RequiresReplace so a spelling-only rewrite is not a replace.
				PlanModifiers: []planmodifier.String{
					enumForm(packageSourcePrefix),
					stringplanmodifier.RequiresReplace(),
				},
			},
			"name": schema.StringAttribute{
				Description:         "The package name (e.g., \"wget\", \"express\").",
				MarkdownDescription: "The package name (e.g., `wget`, `express`).",
				Required:            true,
				// Part of the natural key; see tag.
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"policy": schema.StringAttribute{
				Description:         "The policy for execution rules created from this package rule. The possible values are: ALLOWLIST, ALLOWLIST_COMPILER, BLOCKLIST, SILENT_BLOCKLIST, SILENT_GUI_BLOCKLIST, SILENT_TTY_BLOCKLIST, and CEL. SEATBELT is not supported on package rules, which have no seatbelt policy field.",
				MarkdownDescription: "The policy for execution rules created from this package rule. The possible values are: `ALLOWLIST`, `ALLOWLIST_COMPILER`, `BLOCKLIST`, `SILENT_BLOCKLIST`, `SILENT_GUI_BLOCKLIST`, `SILENT_TTY_BLOCKLIST`, and `CEL`. `SEATBELT` is not supported on package rules, which have no seatbelt policy field.",
				Required:            true,
				Validators: []validator.String{
					stringvalidator.OneOf(packagePolicyAcceptedValues()...),
				},
			},
			"rule_type": schema.StringAttribute{
				Description:         "What type of rule should be created. Uses the broadest available type from GAL, falling back to more specific types if the preferred type isn't available. Only TEAMID, CERTIFICATE, SIGNINGID, CDHASH, and BINARY are supported.",
				MarkdownDescription: "What type of rule should be created. Uses the broadest available type from GAL, falling back to more specific types if the preferred type isn't available. Only `TEAMID`, `CERTIFICATE`, `SIGNINGID`, `CDHASH`, and `BINARY` are supported.",
				Required:            true,
				Validators: []validator.String{
					stringvalidator.OneOf(utils.ProtoEnumValidValues(apipb.RuleType(0).Descriptor())...),
				},
			},
			"min_date": schema.StringAttribute{
				Description:         "Optional: Only include versions released after this date. Format: RFC3339 (e.g., \"2024-01-01T00:00:00Z\").",
				MarkdownDescription: "Optional: Only include versions released after this date. Format: RFC3339 (e.g., `2024-01-01T00:00:00Z`).",
				Optional:            true,
			},
			"max_date": schema.StringAttribute{
				Description:         "Optional: Only include versions released before this date. Format: RFC3339 (e.g., \"2024-12-31T23:59:59Z\").",
				MarkdownDescription: "Optional: Only include versions released before this date. Format: RFC3339 (e.g., `2024-12-31T23:59:59Z`).",
				Optional:            true,
			},
			"version_regexp": schema.StringAttribute{
				Description:         "Optional: Regex to filter version strings.",
				MarkdownDescription: "Optional: Regex to filter version strings.",
				Optional:            true,
			},
			"version_cel": schema.StringAttribute{
				Description:         "Optional: CEL expression selecting which package versions this rule covers. It is evaluated during materialization and ANDed with min_date, max_date, and version_regexp. Variables: version, released_at, target, latest_released_at, version_rank, and version_count. Must return a boolean. This selects versions; cel_expr is the execution-time policy attached to the rules that are created.",
				MarkdownDescription: "Optional: CEL expression selecting which package versions this rule covers. It is evaluated during materialization and ANDed with `min_date`, `max_date`, and `version_regexp`. Variables: `version`, `released_at`, `target`, `latest_released_at`, `version_rank`, and `version_count`. Must return a boolean. This selects versions; `cel_expr` is the execution-time policy attached to the rules that are created.",
				Optional:            true,
			},
			"binary_cel": schema.StringAttribute{
				Description:         "Optional: CEL expression selecting which binaries within a matched version this rule covers. Variables: path, hash, and cdhash. Must return a boolean. Only supported for the BINARY and CDHASH rule types; the other types emit a single identifier that no per-binary path can select against.",
				MarkdownDescription: "Optional: CEL expression selecting which binaries within a matched version this rule covers. Variables: `path`, `hash`, and `cdhash`. Must return a boolean. Only supported for the `BINARY` and `CDHASH` rule types; the other types emit a single identifier that no per-binary path can select against.",
				Optional:            true,
			},
			"block_reason": schema.StringAttribute{
				Description:         "The block reason for the rules created from this package rule. The possible values are: POLICY and MALICIOUS. For blocklist-family policies an unset value defaults to POLICY; leave it unset for non-blocklist policies, which cannot have a block reason. The BLOCK_REASON_-prefixed spellings are deprecated aliases accepted for backwards compatibility.",
				MarkdownDescription: "The block reason for the rules created from this package rule. The possible values are: `POLICY` and `MALICIOUS`. For blocklist-family policies an unset value defaults to `POLICY`; leave it unset for non-blocklist policies, which cannot have a block reason. The `BLOCK_REASON_`-prefixed spellings are deprecated aliases accepted for backwards compatibility.",
				Optional:            true,
				// Computed + blockReasonDefault: the server defaults an unset
				// block_reason to BLOCK_REASON_POLICY for blocklist policies, so we
				// resolve the same default at plan time to avoid a perpetual diff.
				Computed: true,
				Validators: []validator.String{
					stringvalidator.OneOf(blockReasonAcceptedValues()...),
				},
				PlanModifiers: []planmodifier.String{
					// enumForm first; see the same attribute on nps_workshop_rule.
					enumForm(blockReasonPrefix),
					blockReasonDefault{},
				},
			},
			"cel_expr": schema.StringAttribute{
				Description:         "A CEL expression to attach to the rules created from this package rule. Required when the policy is CEL, and rejected otherwise.",
				MarkdownDescription: "A CEL expression to attach to the rules created from this package rule. Required when the policy is `CEL`, and rejected otherwise.",
				Optional:            true,
			},
			"custom_msg": schema.StringAttribute{
				Description:         "A custom message to display to the user when a rule created from this package rule causes Santa to block the execution.",
				MarkdownDescription: "A custom message to display to the user when a rule created from this package rule causes Santa to block the execution.",
				Optional:            true,
			},
			"custom_url": schema.StringAttribute{
				Description:         "A custom URL to redirect the user to when a rule created from this package rule causes Santa to block the execution. Setting a custom URL will override the EventDetailURL used by the Open button.",
				MarkdownDescription: "A custom URL to redirect the user to when a rule created from this package rule causes Santa to block the execution. Setting a custom URL will override the `EventDetailURL` used by the Open button.",
				Optional:            true,
			},
			"event_detail_button_label": schema.StringAttribute{
				Description:         "A custom label for the Open button in the Santa UI. At most 48 characters.",
				MarkdownDescription: "A custom label for the Open button in the Santa UI. At most 48 characters.",
				Optional:            true,
				Validators:          eventDetailButtonLabelValidators(),
			},

			// Computed value, returned from Create. The ID changes on every
			// upsert (including in-place updates), so it is intentionally left
			// without UseStateForUnknown: it plans as "known after apply"
			// whenever the rule changes.
			"id": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "The server-generated ID of this package rule. This ID is reassigned on every upsert, including in-place updates, so it must not be relied on as a stable identifier across applies.",
			},
		},
	}
}

// ConfigValidators mirrors the server-side field combination checks so a bad
// config fails at plan time rather than mid-apply. The CEL expressions
// themselves are only validated by the server.
func (r *PackageRuleResource) ConfigValidators(ctx context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		utils.ConfigValidatorFunc("Validate package rule field combinations", func(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
			var data PackageRuleResourceModel
			resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

			policy := data.Policy.ValueString()
			if policy == "CEL" && !data.CELExpr.IsUnknown() && data.CELExpr.ValueString() == "" {
				resp.Diagnostics.AddAttributeError(path.Root("cel_expr"), "CEL expression is required", "cel_expr is required when policy is set to CEL")
			}
			if policy != "CEL" && policy != "" && data.CELExpr.ValueString() != "" {
				resp.Diagnostics.AddAttributeError(path.Root("cel_expr"), "CEL expression is not allowed", "cel_expr can only be set when policy is set to CEL")
			}
			if data.BlockReason.ValueString() != "" && !strings.Contains(policy, "BLOCKLIST") && policy != "" {
				resp.Diagnostics.AddAttributeError(path.Root("block_reason"), "Block reason is only valid for blocklist policies", "")
			}
			if ruleType := data.RuleType.ValueString(); data.BinaryCEL.ValueString() != "" && ruleType != "BINARY" && ruleType != "CDHASH" && ruleType != "" {
				resp.Diagnostics.AddAttributeError(path.Root("binary_cel"), "Binary CEL is not supported for this rule type", "binary_cel is only supported for the BINARY and CDHASH rule types")
			}
		}),
	}
}

func (r *PackageRuleResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	// Prevent panic if the provider has not been configured.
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

func (r *PackageRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data PackageRuleResourceModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	rule := buildPackageRule(data, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	crResp, err := r.client.CreatePackageRule(ctx, apipb.CreatePackageRuleRequest_builder{
		Rule: rule,
	}.Build())
	if err != nil {
		resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to create package rule: %v", err))
		return
	}

	data.Id = types.Int64Value(crResp.GetRuleId())
	tflog.Info(ctx, fmt.Sprintf("Created package rule: %d", data.Id.ValueInt64()))

	// Set the identity
	resp.Diagnostics.Append(resp.Identity.Set(ctx, PackageRuleIdentityModel{Id: data.Id})...)

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *PackageRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data PackageRuleResourceModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Query for the rule by ID, or by (name, source, tag) combination.
	// During import, only ID is set, so we must avoid sending empty enum values
	// (like source) which the server would reject.
	filter := fmt.Sprintf(`rule_id = %d`, data.Id.ValueInt64())
	if !data.Source.IsNull() && !data.Source.IsUnknown() && data.Source.ValueString() != "" {
		filter += fmt.Sprintf(` OR (name = "%s" AND source = "%s" AND tag = "%s")`,
			data.Name.ValueString(),
			utils.NormalizeEnum(data.Source.ValueString(), packageSourcePrefix),
			data.Tag.ValueString())
	}

	ret, err := r.client.ListPackageRules(ctx, apipb.ListPackageRulesRequest_builder{
		Filter:   proto.String(filter),
		PageSize: proto.Uint32(1),
	}.Build())
	if err != nil {
		resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to list package rules: %v", err))
		return
	}
	if len(ret.GetRules()) == 0 {
		// The rule was not found, remove it from the state so Terraform will offer
		// to create it.
		tflog.Info(ctx, fmt.Sprintf("Package rule %d not found", data.Id.ValueInt64()))
		resp.State.RemoveResource(ctx)
		return
	}

	// Now that we've found the rule, overwrite the state data with the actual
	// values retrieved via the API.
	packageRuleToModel(ret.GetRules()[0], &data)

	// Set the identity
	resp.Diagnostics.Append(resp.Identity.Set(ctx, PackageRuleIdentityModel{Id: data.Id})...)

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// packageRuleToModel overwrites the model with the values the server returned.
// Every field is assigned, including the optional ones: a field the server no
// longer reports becomes null so clearing it outside Terraform shows up as
// drift instead of keeping the stale state value. The prior model values are
// only consulted for the spelling of the prefixed enums (source, block_reason),
// so a deprecated PACKAGE_SOURCE_/BLOCK_REASON_-prefixed config does not churn
// in state.
func packageRuleToModel(rule *apipb.PackageRule, data *PackageRuleResourceModel) {
	data.Id = types.Int64Value(rule.GetRuleId())
	data.Tag = types.StringValue(rule.GetTag())
	data.Source = types.StringValue(utils.MatchEnumForm(data.Source.ValueString(), rule.GetSource().String(), packageSourcePrefix))
	data.Name = types.StringValue(rule.GetName())
	data.Policy = types.StringValue(rule.GetPolicy().String())
	data.RuleType = types.StringValue(rule.GetRuleType().String())

	data.MinDate = types.StringNull()
	if rule.HasMinDate() {
		data.MinDate = types.StringValue(rule.GetMinDate().AsTime().Format(time.RFC3339))
	}
	data.MaxDate = types.StringNull()
	if rule.HasMaxDate() {
		data.MaxDate = types.StringValue(rule.GetMaxDate().AsTime().Format(time.RFC3339))
	}
	if rule.GetBlockReason() == apipb.Rule_BLOCK_REASON_UNSPECIFIED {
		data.BlockReason = types.StringNull()
	} else {
		data.BlockReason = types.StringValue(utils.MatchEnumForm(data.BlockReason.ValueString(), rule.GetBlockReason().String(), blockReasonPrefix))
	}

	data.VersionRegexp = emptyStringToNull(rule.GetVersionRegexp())
	data.VersionCEL = emptyStringToNull(rule.GetVersionCel())
	data.BinaryCEL = emptyStringToNull(rule.GetBinaryCel())
	data.CELExpr = emptyStringToNull(rule.GetCelExpr())
	data.CustomMsg = emptyStringToNull(rule.GetCustomMsg())
	data.CustomURL = emptyStringToNull(rule.GetCustomUrl())
	data.EventDetailButtonLabel = emptyStringToNull(rule.GetEventDetailButtonLabel())
}

// buildPackageRule builds the (upsert) PackageRule from the model.
func buildPackageRule(data PackageRuleResourceModel, diags *diag.Diagnostics) *apipb.PackageRule {
	source := apipb.PackageSource_value[utils.NormalizeEnum(data.Source.ValueString(), packageSourcePrefix)]
	policy := apipb.Policy_value[data.Policy.ValueString()]
	ruleType := apipb.RuleType_value[data.RuleType.ValueString()]

	builder := apipb.PackageRule_builder{
		Tag:                    data.Tag.ValueString(),
		Source:                 apipb.PackageSource(source),
		Name:                   data.Name.ValueString(),
		Policy:                 apipb.Policy(policy),
		RuleType:               apipb.RuleType(ruleType),
		VersionRegexp:          data.VersionRegexp.ValueString(),
		VersionCel:             data.VersionCEL.ValueString(),
		BinaryCel:              data.BinaryCEL.ValueString(),
		CelExpr:                data.CELExpr.ValueString(),
		CustomMsg:              data.CustomMsg.ValueString(),
		CustomUrl:              data.CustomURL.ValueString(),
		EventDetailButtonLabel: data.EventDetailButtonLabel.ValueString(),
	}

	if br := data.BlockReason.ValueString(); br != "" {
		builder.BlockReason = apipb.Rule_BlockReason(apipb.Rule_BlockReason_value[utils.NormalizeEnum(br, blockReasonPrefix)])
	}

	if !data.MinDate.IsNull() && !data.MinDate.IsUnknown() {
		t, err := time.Parse(time.RFC3339, data.MinDate.ValueString())
		if err != nil {
			diags.AddError("Invalid min_date", fmt.Sprintf("Failed to parse min_date: %v", err))
		} else {
			builder.MinDate = timestamppb.New(t)
		}
	}

	if !data.MaxDate.IsNull() && !data.MaxDate.IsUnknown() {
		t, err := time.Parse(time.RFC3339, data.MaxDate.ValueString())
		if err != nil {
			diags.AddError("Invalid max_date", fmt.Sprintf("Failed to parse max_date: %v", err))
		} else {
			builder.MaxDate = timestamppb.New(t)
		}
	}

	return builder.Build()
}

func (r *PackageRuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan PackageRuleResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	newID, diags := r.upsertPackageRule(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if newID.IsNull() {
		return
	}
	plan.Id = newID
	tflog.Info(ctx, fmt.Sprintf("Updated package rule: %d", plan.Id.ValueInt64()))

	resp.Diagnostics.Append(resp.Identity.Set(ctx, PackageRuleIdentityModel{Id: plan.Id})...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// upsertPackageRule performs an atomic update via the CreatePackageRule upsert
// RPC (keyed on (tag, name, source)) and returns the new rule ID. The server
// supersedes the existing rule sharing this key and returns a new ID, so the
// update is atomic and a failure leaves the old rule in place. The key
// attributes are RequiresReplace, so Update only ever changes non-key fields
// where the server is guaranteed to supersede; we never delete the old rule
// ourselves. Returns a null ID (with diagnostics) on failure.
func (r *PackageRuleResource) upsertPackageRule(ctx context.Context, plan PackageRuleResourceModel) (types.Int64, diag.Diagnostics) {
	var diags diag.Diagnostics

	rule := buildPackageRule(plan, &diags)
	if diags.HasError() {
		return types.Int64Null(), diags
	}

	crResp, err := r.client.CreatePackageRule(ctx, apipb.CreatePackageRuleRequest_builder{
		Rule: rule,
	}.Build())
	if err != nil {
		diags.AddError("Client Error", fmt.Sprintf("Failed to update package rule: %v", err))
		return types.Int64Null(), diags
	}
	return types.Int64Value(crResp.GetRuleId()), diags
}

func (r *PackageRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data PackageRuleResourceModel

	// Read Terraform prior state data into the model, which will give us the
	// rule ID to delete with.
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	ruleId := data.Id.ValueInt64()
	_, err := r.client.DeletePackageRule(ctx, apipb.DeletePackageRuleRequest_builder{
		RuleId: proto.Int64(ruleId),
	}.Build())
	if err != nil && !isRuleDeleteNoOp(err) {
		resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to delete package rule: %v", err))
		return
	}

	tflog.Info(ctx, fmt.Sprintf("Deleted package rule: %d", ruleId))
}

func (r *PackageRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	// Import a package rule by ID, which will trigger a Read.
	id, err := strconv.ParseInt(req.ID, 10, 64)
	if err != nil {
		resp.Diagnostics.AddError("Invalid ID", fmt.Sprintf("Failed to parse ID %q as integer: %v", req.ID, err))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}

func (r *PackageRuleResource) IdentitySchema(ctx context.Context, req resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = identityschema.Schema{
		Attributes: map[string]identityschema.Attribute{
			"id": identityschema.Int64Attribute{
				RequiredForImport: true,
			},
		},
	}
}

func NewPackageRuleListResource() list.ListResource {
	return &PackageRuleResource{}
}

func (r *PackageRuleResource) ListResourceConfigSchema(ctx context.Context, req list.ListResourceSchemaRequest, resp *list.ListResourceSchemaResponse) {
	resp.Schema = listschema.Schema{
		Description: "List all package rules in the Workshop instance.",
		Attributes:  map[string]listschema.Attribute{},
	}
}

func (r *PackageRuleResource) List(ctx context.Context, req list.ListRequest, stream *list.ListResultsStream) {
	stream.Results = func(push func(list.ListResult) bool) {
		rules, err := collectPages(func(page int) ([]*apipb.PackageRule, bool, error) {
			ret, err := r.client.ListPackageRules(ctx, apipb.ListPackageRulesRequest_builder{
				PageSize: proto.Uint32(uint32(listPageSize)),
				Page:     proto.Uint32(uint32(page)),
			}.Build())
			if err != nil {
				return nil, false, err
			}
			return ret.GetRules(), ret.GetMore(), nil
		}, func(rule *apipb.PackageRule) string {
			return strconv.FormatInt(rule.GetRuleId(), 10)
		})
		if err != nil {
			result := req.NewListResult(ctx)
			result.Diagnostics.AddError("Client Error", "Failed to list package rules: "+err.Error())
			push(result)
			return
		}

		for _, rule := range rules {
			result := req.NewListResult(ctx)
			result.DisplayName = rule.GetName()

			result.Diagnostics.Append(result.Identity.Set(ctx, PackageRuleIdentityModel{
				Id: types.Int64Value(rule.GetRuleId()),
			})...)

			if req.IncludeResource {
				// A fresh model has a null source, so the short (canonical)
				// spelling is used.
				var model PackageRuleResourceModel
				packageRuleToModel(rule, &model)

				result.Diagnostics.Append(result.Resource.Set(ctx, model)...)
			}

			if !push(result) {
				return
			}
		}
	}
}
