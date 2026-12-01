// Copyright 2025 North Pole Security, Inc.
package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int32validator"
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
	"github.com/northpolesec/terraform-provider-nps/internal/utils"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	svcpb "buf.build/gen/go/northpolesec/workshop-api/grpc/go/workshop/v1/workshopv1grpc"
	apipb "buf.build/gen/go/northpolesec/workshop-api/protocolbuffers/go/workshop/v1"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.Resource = &RuleResource{}
var _ resource.ResourceWithConfigure = &RuleResource{}
var _ resource.ResourceWithImportState = &RuleResource{}
var _ resource.ResourceWithIdentity = &RuleResource{}
var _ resource.ResourceWithModifyPlan = &RuleResource{}
var _ list.ListResource = &RuleResource{}
var _ list.ListResourceWithConfigure = &RuleResource{}

func NewRuleResource() resource.Resource {
	return &RuleResource{}
}

// RuleResource defines the resource implementation.
type RuleResource struct {
	client svcpb.WorkshopServiceClient
}

// RuleIdentityModel describes the identity data model.
type RuleIdentityModel struct {
	Id types.String `tfsdk:"id"`
}

// RuleResourceModel describes the resource data model.
type RuleResourceModel struct {
	Identifier             types.String                    `tfsdk:"identifier"`
	RuleType               types.String                    `tfsdk:"rule_type"`
	Policy                 types.String                    `tfsdk:"policy"`
	BlockReason            types.String                    `tfsdk:"block_reason"`
	Tag                    types.String                    `tfsdk:"tag"`
	Comment                types.String                    `tfsdk:"comment"`
	CustomMsg              types.String                    `tfsdk:"custom_msg"`
	CustomURL              types.String                    `tfsdk:"custom_url"`
	EventDetailButtonLabel types.String                    `tfsdk:"event_detail_button_label"`
	CELExpr                types.String                    `tfsdk:"cel_expr"`
	SeatbeltPolicy         types.String                    `tfsdk:"seatbelt_policy"`
	AffectedHostThreshold  *RuleAffectedHostThresholdModel `tfsdk:"affected_host_threshold"`

	Id types.String `tfsdk:"id"`
}

// RuleAffectedHostThresholdModel describes the affected_host_threshold block.
type RuleAffectedHostThresholdModel struct {
	HostCount types.Int32 `tfsdk:"host_count"`
	Days      types.Int32 `tfsdk:"days"`
}

// blockReasonPrefix is stripped from Rule.BlockReason values in HCL: users
// write POLICY, the proto says BLOCK_REASON_POLICY. The prefixed spellings are
// deprecated aliases during a compatibility window. Shared by the rule and
// package rule resources, which both carry a block_reason.
const blockReasonPrefix = "BLOCK_REASON_"

// blockReasonAcceptedValues is the block_reason validator list: both spellings
// of every meaningful reason. BLOCK_REASON_UNSPECIFIED is the enum's zero
// value, which ProtoEnumAcceptedValues drops; it is the unset/default case
// handled by blockReasonDefault.
func blockReasonAcceptedValues() []string {
	return utils.ProtoEnumAcceptedValues(apipb.Rule_BlockReason(0).Descriptor(), blockReasonPrefix)
}

// rulePolicyValidValues is the policy validator list minus REMOVE, which marks
// an existing rule for deletion during rule download rather than describing a
// rule's own state. Declaring one is meaningless: deleting the resource is how
// Terraform removes a rule. Shared by the rule and package rule resources.
func rulePolicyValidValues() []string {
	return slices.DeleteFunc(
		utils.ProtoEnumValidValues(apipb.Policy(0).Descriptor()),
		func(s string) bool { return s == "REMOVE" },
	)
}

// blockReasonDefault resolves an unset block_reason the same way the server
// does: blocklist-family policies default to POLICY, while other policies
// (which the server forbids a block reason on) resolve to null. This keeps an
// unset block_reason from showing a perpetual diff without copying the value
// back from server state.
type blockReasonDefault struct{}

func (m blockReasonDefault) Description(context.Context) string {
	return "Defaults block_reason to POLICY for blocklist policies when unset."
}

func (m blockReasonDefault) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (m blockReasonDefault) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	// Respect an explicitly configured value.
	if !req.ConfigValue.IsNull() {
		return
	}

	var policy types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("policy"), &policy)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// The policy may reference an unknown value (e.g. another resource's
	// computed attribute). We can't resolve the default until it is known, so
	// leave block_reason unknown to be resolved on a later plan.
	if policy.IsUnknown() {
		resp.PlanValue = types.StringUnknown()
		return
	}

	resolved := resolveBlockReason(policy.ValueString())

	// Keep the spelling already in state when it names the same reason, so a
	// state written with the deprecated BLOCK_REASON_-prefixed form doesn't
	// churn to the short form on the next plan. enumForm can't do this: it only
	// sees the plan value the framework filled in from config, not the default
	// resolved here.
	if !resolved.IsNull() && !req.StateValue.IsNull() &&
		utils.NormalizeEnum(req.StateValue.ValueString(), blockReasonPrefix) == utils.NormalizeEnum(resolved.ValueString(), blockReasonPrefix) {
		resp.PlanValue = req.StateValue
		return
	}

	resp.PlanValue = resolved
}

// resolveBlockReason returns the block_reason for an unset config value given
// the rule's policy: blocklist-family policies default to POLICY (matching the
// server's BLOCK_REASON_POLICY), everything else resolves to null.
func resolveBlockReason(policy string) types.String {
	if strings.Contains(policy, "BLOCKLIST") {
		return types.StringValue(utils.ShortEnum("BLOCK_REASON_POLICY", blockReasonPrefix))
	}
	return types.StringNull()
}

func (r *RuleResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_workshop_rule"
	// The rule ID (used as the identity) changes on every upsert, including
	// in-place updates, so the identity is mutable across the resource's life.
	resp.ResourceBehavior.MutableIdentity = true
}

func (r *RuleResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "The nps_workshop_rule resource manages rules. You need the read:rules and write:rules permissions. Changing policy or comment updates the existing rule. Changing identifier or rule_type replaces it with a rule for a different binary, certificate, or signing identity. That's a different target, so hosts don't need both rules at once. Changing tag alone moves the same rule to a different host group. Terraform destroys the old rule first, so neither tag has it until the new one is created. Set create_before_destroy if you want the new tag to have the rule before the old tag loses it.",
		MarkdownDescription: "The `nps_workshop_rule` resource manages rules.\n\nYou need the `read:rules` and `write:rules` permissions.\n\nChanging `policy` or `comment` updates the existing rule. Changing `identifier` or `rule_type` replaces it with a rule for a different binary, certificate, or signing identity. That's a different target, so hosts don't need both rules at once. Changing `tag` alone moves the same rule to a different host group. Terraform destroys the old rule first, so neither tag has it until the new one is created. Set `create_before_destroy` if you want the new tag to have the rule before the old tag loses it.",

		Attributes: map[string]schema.Attribute{
			"identifier": schema.StringAttribute{
				Description:         "The identifier for this rule. The format of this identifier depends on the rule type.",
				MarkdownDescription: "The identifier for this rule. The format of this identifier depends on the rule type.",
				Required:            true,
				// Part of the natural key (identifier, rule_type, tag). The upsert
				// only supersedes the old rule when the key matches, so changing the
				// key must replace rather than update in place.
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"rule_type": schema.StringAttribute{
				Description:         "The type of this rule. The possible values are: BINARY, CERTIFICATE, TEAMID, SIGNINGID, and CDHASH.",
				MarkdownDescription: "The type of this rule. The possible values are: `BINARY`, `CERTIFICATE`, `TEAMID`, `SIGNINGID`, and `CDHASH`.",
				Required:            true,
				Validators: []validator.String{
					stringvalidator.OneOf(utils.ProtoEnumValidValues(apipb.RuleType(0).Descriptor())...),
				},
				// Part of the natural key; see identifier.
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"policy": schema.StringAttribute{
				Description:         "The policy for this rule. The possible values are: ALLOWLIST, ALLOWLIST_COMPILER, BLOCKLIST, SILENT_BLOCKLIST, SILENT_GUI_BLOCKLIST, SILENT_TTY_BLOCKLIST, CEL, and SEATBELT.",
				MarkdownDescription: "The policy for this rule. The possible values are: `ALLOWLIST`, `ALLOWLIST_COMPILER`, `BLOCKLIST`, `SILENT_BLOCKLIST`, `SILENT_GUI_BLOCKLIST`, `SILENT_TTY_BLOCKLIST`, `CEL`, and `SEATBELT`.",
				Required:            true,
				Validators: []validator.String{
					stringvalidator.OneOf(rulePolicyValidValues()...),
				},
			},
			"block_reason": schema.StringAttribute{
				Description:         "The block reason for this rule. The possible values are: POLICY and MALICIOUS. For blocklist-family policies an unset value defaults to POLICY; leave it unset for non-blocklist policies, which cannot have a block reason. The BLOCK_REASON_-prefixed spellings are deprecated aliases accepted for backwards compatibility.",
				MarkdownDescription: "The block reason for this rule. The possible values are: `POLICY` and `MALICIOUS`. For blocklist-family policies an unset value defaults to `POLICY`; leave it unset for non-blocklist policies, which cannot have a block reason. The `BLOCK_REASON_`-prefixed spellings are deprecated aliases accepted for backwards compatibility.",
				Optional:            true,
				// Computed + blockReasonDefault: for blocklist policies the server
				// treats an unset block_reason as BLOCK_REASON_POLICY. We resolve
				// that default ourselves at plan time so an unset value does not
				// produce a perpetual diff against the server-assigned POLICY.
				Computed: true,
				Validators: []validator.String{
					stringvalidator.OneOf(blockReasonAcceptedValues()...),
				},
				PlanModifiers: []planmodifier.String{
					// enumForm first: a spelling-only rewrite must not read as a
					// change before blockReasonDefault considers the config unset.
					enumForm(blockReasonPrefix),
					blockReasonDefault{},
				},
			},
			"tag": schema.StringAttribute{
				Description:         "The tag for this rule. The tag determines which hosts this rule will apply to. The tag must already exist in Workshop.",
				MarkdownDescription: "The tag for this rule. The tag determines which hosts this rule will apply to. The tag must already exist in Workshop.",
				Required:            true,
				// Part of the natural key; see identifier.
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"cel_expr": schema.StringAttribute{
				Description:         "A CEL expression to evaluate when this rule matches. Only valid when the policy is set to CEL.",
				MarkdownDescription: "A CEL expression to evaluate when this rule matches. Only valid when the policy is set to `CEL`.",
				Optional:            true,
			},
			"seatbelt_policy": schema.StringAttribute{
				Description:         "The seatbelt policy to apply when running the targeted process under `santactl sandbox`. Required when the policy is set to SEATBELT, or when the policy is CEL and the CEL expression can return SEATBELT.",
				MarkdownDescription: "The seatbelt policy to apply when running the targeted process under `santactl sandbox`. Required when the policy is set to `SEATBELT`, or when the policy is `CEL` and the CEL expression can return `SEATBELT`.",
				Optional:            true,
			},
			"comment": schema.StringAttribute{
				MarkdownDescription: "A comment to add to this rule. Will be displayed in the Workshop UI.",
				Optional:            true,
			},
			"custom_msg": schema.StringAttribute{
				MarkdownDescription: "A custom message to display to the user when this rule causes Santa to block the execution.",
				Optional:            true,
			},
			"custom_url": schema.StringAttribute{
				Description:         "A custom URL to redirect the user to when this rule causes Santa to block the execution. Setting a custom URL will override the EventDetailURL used by the Open button.",
				MarkdownDescription: "A custom URL to redirect the user to when this rule causes Santa to block the execution. Setting a custom URL will override the `EventDetailURL` used by the Open button.",
				Optional:            true,
			},
			"event_detail_button_label": schema.StringAttribute{
				Description:         "A custom label for the Open button in the Santa UI when this rule causes Santa to block the execution. At most 48 characters.",
				MarkdownDescription: "A custom label for the Open button in the Santa UI when this rule causes Santa to block the execution. At most 48 characters.",
				Optional:            true,
				Validators:          eventDetailButtonLabelValidators(),
			},

			// Computed value, returned from Create. The ID changes on every
			// upsert (including in-place updates), so it is intentionally left
			// without UseStateForUnknown: it plans as "known after apply"
			// whenever the rule changes.
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The server-generated ID of this rule. This ID is reassigned on every upsert, including in-place updates, so it must not be relied on as a stable identifier across applies.",
			},
		},

		Blocks: map[string]schema.Block{
			"affected_host_threshold": schema.SingleNestedBlock{
				Description:         "If set, the server will count how many hosts (matching the rule's tag) have run a binary covered by this rule's identifier and rule_type within the lookback window. If the count is greater than or equal to host_count, the rule is not created and a FailedPrecondition error is returned. The check applies the same identifier match used for resolution; for CEL/SEATBELT rules the count reflects the underlying identifier and may overstate the true impact. Note: this block is only supported in Workshop 2025.5 and later; in earlier versions it will be ignored by the server.",
				MarkdownDescription: "If set, the server will count how many hosts (matching the rule's tag) have run a binary covered by this rule's `identifier` and `rule_type` within the lookback window. If the count is greater than or equal to `host_count`, the rule is not created and a `FailedPrecondition` error is returned. The check applies the same identifier match used for resolution; for `CEL`/`SEATBELT` rules the count reflects the underlying identifier and may overstate the true impact. **Note:** this block is only supported in Workshop 2025.5 and later; in earlier versions it will be ignored by the server.",
				Attributes: map[string]schema.Attribute{
					"host_count": schema.Int32Attribute{
						Description:         "The rule is rejected when at least this many hosts have run a covered binary within the lookback window. Must be greater than 0. Required when affected_host_threshold is set.",
						MarkdownDescription: "The rule is rejected when at least this many hosts have run a covered binary within the lookback window. Must be greater than `0`. Required when `affected_host_threshold` is set.",
						Optional:            true,
						Validators: []validator.Int32{
							int32validator.AtLeast(1),
						},
					},
					"days": schema.Int32Attribute{
						Description:         "Lookback window in days for counting hosts. Must be in [1, 90]. Required when affected_host_threshold is set.",
						MarkdownDescription: "Lookback window in days for counting hosts. Must be in `[1, 90]`. Required when `affected_host_threshold` is set.",
						Optional:            true,
						Validators: []validator.Int32{
							int32validator.Between(1, 90),
						},
					},
				},
			},
		},
	}
}

func (r *RuleResource) ConfigValidators(ctx context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		utils.ConfigValidatorFunc("Validate CEL rules have an expression", func(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
			var data RuleResourceModel
			resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

			// Every blocklist-family policy takes a block reason, matching the
			// server (and resolveBlockReason).
			if data.BlockReason.ValueString() != "" && !strings.Contains(data.Policy.ValueString(), "BLOCKLIST") && data.Policy.ValueString() != "" {
				resp.Diagnostics.AddError("Block reason is only valid for blocklist rules", "")
			}

			if data.Policy.ValueString() == "CEL" && data.CELExpr.ValueString() == "" {
				resp.Diagnostics.AddError("CEL expression is required", "CEL expression is required when policy is set to CEL")
			}

			// A seatbelt_policy interpolated from another resource is unknown at
			// validate time; skip the check and let a later plan/apply resolve it.
			if data.Policy.ValueString() == "SEATBELT" && !data.SeatbeltPolicy.IsUnknown() && data.SeatbeltPolicy.ValueString() == "" {
				resp.Diagnostics.AddError("Seatbelt policy is required", "seatbelt_policy is required when policy is set to SEATBELT")
			}

			if data.AffectedHostThreshold != nil {
				if data.AffectedHostThreshold.HostCount.IsNull() {
					resp.Diagnostics.AddAttributeError(
						path.Root("affected_host_threshold").AtName("host_count"),
						"host_count is required",
						"host_count is required when affected_host_threshold is set",
					)
				}
				if data.AffectedHostThreshold.Days.IsNull() {
					resp.Diagnostics.AddAttributeError(
						path.Root("affected_host_threshold").AtName("days"),
						"days is required",
						"days is required when affected_host_threshold is set",
					)
				}
			}
		}),
	}
}

// ModifyPlan validates the CEL expression against the server during plan. This
// can't live in ConfigValidators because those run during the validate walk,
// before the provider (and thus the client) is configured. ModifyPlan runs at
// plan time when the client is available.
func (r *RuleResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	// No plan to validate on destroy, and the client may be unset if the
	// provider isn't fully configured (e.g. during validate).
	if req.Plan.Raw.IsNull() || r.client == nil {
		return
	}

	var data RuleResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(r.validateCELExpr(ctx, data.Policy, data.CELExpr, data.SeatbeltPolicy)...)
}

// validateCELExpr asks the server to validate the rule's CEL expression. It is a
// no-op unless the policy is CEL and the expression is known and non-empty (an
// expression interpolated from another resource may still be unknown at plan).
// When the server reports the expression can return SEATBELT, seatbelt_policy is
// required; we enforce that here since it depends on the server's analysis.
func (r *RuleResource) validateCELExpr(ctx context.Context, policy, celExpr, seatbeltPolicy types.String) diag.Diagnostics {
	var diags diag.Diagnostics
	if policy.ValueString() != "CEL" || celExpr.IsUnknown() || celExpr.ValueString() == "" {
		return diags
	}

	valResp, err := r.client.ValidateCELRule(ctx, apipb.ValidateCELRuleRequest_builder{
		Expression: proto.String(celExpr.ValueString()),
	}.Build())
	if err != nil {
		msg := err.Error()
		if st, ok := status.FromError(err); ok {
			msg = st.Message()
		}
		diags.AddAttributeError(
			path.Root("cel_expr"),
			"Invalid CEL expression",
			fmt.Sprintf("The CEL expression failed validation: %s", msg),
		)
		return diags
	}

	// A seatbelt_policy interpolated from another resource may still be unknown;
	// skip the check and let a later plan resolve it.
	if valResp.GetCanReturnSeatbelt() && !seatbeltPolicy.IsUnknown() && seatbeltPolicy.ValueString() == "" {
		diags.AddAttributeError(
			path.Root("seatbelt_policy"),
			"Seatbelt policy is required",
			"seatbelt_policy is required because this CEL expression can return SEATBELT",
		)
	}
	return diags
}

func (r *RuleResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

func (r *RuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data RuleResourceModel

	// Read Terraform plan data into the model
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	crResp, err := r.client.CreateRule(ctx, buildCreateRuleRequest(data))
	if err != nil {
		resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to create rule: %v", err))
		return
	}

	data.Id = types.StringValue(crResp.GetRuleId())

	// Set the identity
	resp.Diagnostics.Append(resp.Identity.Set(ctx, RuleIdentityModel{Id: data.Id})...)

	// Save data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// buildCreateRuleRequest builds the (upsert) CreateRuleRequest from the model.
func buildCreateRuleRequest(data RuleResourceModel) *apipb.CreateRuleRequest {
	ruleType := apipb.RuleType_value[data.RuleType.ValueString()]
	rulePolicy := apipb.Policy_value[data.Policy.ValueString()]

	ruleBuilder := apipb.Rule_builder{
		Identifier:             data.Identifier.ValueString(),
		RuleType:               apipb.RuleType(ruleType),
		Policy:                 apipb.Policy(rulePolicy),
		Tag:                    data.Tag.ValueString(),
		Comment:                data.Comment.ValueString(),
		CustomMsg:              data.CustomMsg.ValueString(),
		CustomUrl:              data.CustomURL.ValueString(),
		EventDetailButtonLabel: data.EventDetailButtonLabel.ValueString(),
		CelExpr:                data.CELExpr.ValueString(),
		SeatbeltPolicy:         data.SeatbeltPolicy.ValueString(),
	}
	if br := data.BlockReason.ValueString(); br != "" {
		ruleBuilder.BlockReason = apipb.Rule_BlockReason(apipb.Rule_BlockReason_value[utils.NormalizeEnum(br, blockReasonPrefix)])
	}

	createReq := apipb.CreateRuleRequest_builder{
		Rule: ruleBuilder.Build(),
	}
	if data.AffectedHostThreshold != nil {
		threshold := apipb.CreateRuleRequest_AffectedHostThreshold_builder{}
		if !data.AffectedHostThreshold.HostCount.IsNull() && !data.AffectedHostThreshold.HostCount.IsUnknown() {
			threshold.HostCount = proto.Int32(data.AffectedHostThreshold.HostCount.ValueInt32())
		}
		if !data.AffectedHostThreshold.Days.IsNull() && !data.AffectedHostThreshold.Days.IsUnknown() {
			threshold.Days = proto.Int32(data.AffectedHostThreshold.Days.ValueInt32())
		}
		createReq.AffectedHostThreshold = threshold.Build()
	}
	return createReq.Build()
}

func (r *RuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data RuleResourceModel

	// Read Terraform prior state data into the model
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Most of the time we want to find a rule by its ID, which works for importing
	// and seeing that a rule still exists. However, if a rule has been "updated" the
	// rule ID will change, so we need to query by the triplet of identifier, rule_type,
	// and tag instead. This lets Terraform show a diff instead of appearing to create
	// the rule from scratch.
	filter := ruleReadFilter(data)

	ret, err := r.client.ListRules(ctx, apipb.ListRulesRequest_builder{
		Filter:   proto.String(filter),
		PageSize: proto.Int32(1),
	}.Build())
	if err != nil {
		resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to list rules: %v", err))
		return
	}
	if len(ret.GetRules()) == 0 {
		// The rule was not found, remove it from the state so Terraform will offer
		// to create it.
		resp.State.RemoveResource(ctx)
		return
	}

	// Now that we've found the rule, overwrite the state data with the actual
	// values retrieved via the API.
	rule := ret.GetRules()[0]
	data.Id = types.StringValue(rule.GetRuleId())
	data.Identifier = types.StringValue(rule.GetIdentifier())
	data.RuleType = types.StringValue(rule.GetRuleType().String())
	data.Policy = types.StringValue(rule.GetPolicy().String())
	data.Tag = types.StringValue(rule.GetTag())

	if rule.GetBlockReason() != apipb.Rule_BLOCK_REASON_UNSPECIFIED {
		data.BlockReason = types.StringValue(utils.MatchEnumForm(data.BlockReason.ValueString(), rule.GetBlockReason().String(), blockReasonPrefix))
	}
	if rule.GetComment() != "" {
		data.Comment = types.StringValue(rule.GetComment())
	}
	if rule.GetCustomMsg() != "" {
		data.CustomMsg = types.StringValue(rule.GetCustomMsg())
	}
	if rule.GetCustomUrl() != "" {
		data.CustomURL = types.StringValue(rule.GetCustomUrl())
	}
	data.EventDetailButtonLabel = emptyStringToNull(rule.GetEventDetailButtonLabel())
	if rule.GetCelExpr() != "" {
		data.CELExpr = types.StringValue(rule.GetCelExpr())
	}
	if rule.GetSeatbeltPolicy() != "" {
		data.SeatbeltPolicy = types.StringValue(rule.GetSeatbeltPolicy())
	}

	// Set the identity
	resp.Diagnostics.Append(resp.Identity.Set(ctx, RuleIdentityModel{Id: data.Id})...)

	// Save updated data into Terraform state
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *RuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan RuleResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	newID, diags := r.upsertRule(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if newID.IsNull() {
		return
	}
	plan.Id = newID

	resp.Diagnostics.Append(resp.Identity.Set(ctx, RuleIdentityModel{Id: plan.Id})...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// upsertRule performs an atomic update via the CreateRule upsert RPC and
// returns the new rule ID. CreateRule is an upsert: the server supersedes the
// existing rule sharing this rule's (tag, rule_type, identifier) key and
// returns a new ID, so the update is atomic and a failure leaves the old rule
// in place. The key attributes are RequiresReplace, so Update only ever changes
// non-key fields where the server is guaranteed to supersede; we never delete
// the old rule ourselves. Returns a null ID (with diagnostics) on failure.
func (r *RuleResource) upsertRule(ctx context.Context, plan RuleResourceModel) (types.String, diag.Diagnostics) {
	var diags diag.Diagnostics

	crResp, err := r.client.CreateRule(ctx, buildCreateRuleRequest(plan))
	if err != nil {
		diags.AddError("Client Error", fmt.Sprintf("Failed to update rule: %v", err))
		return types.StringNull(), diags
	}
	return types.StringValue(crResp.GetRuleId()), diags
}

func (r *RuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data RuleResourceModel

	// Read Terraform prior state data into the model, which will give us the
	// rule ID to delete with.
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	_, err := r.client.DeleteRule(ctx, apipb.DeleteRuleRequest_builder{
		RuleId: proto.String(data.Id.ValueString()),
	}.Build())
	if err != nil && !isRuleDeleteNoOp(err) {
		resp.Diagnostics.AddError("Client Error", fmt.Sprintf("Failed to delete rule: %v", err))
		return
	}
}

func (r *RuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	// Import a rule by ID, which will trigger a Read.
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (r *RuleResource) IdentitySchema(ctx context.Context, req resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = identityschema.Schema{
		Attributes: map[string]identityschema.Attribute{
			"id": identityschema.StringAttribute{
				RequiredForImport: true,
			},
		},
	}
}

func NewRuleListResource() list.ListResource {
	return &RuleResource{}
}

func (r *RuleResource) ListResourceConfigSchema(ctx context.Context, req list.ListResourceSchemaRequest, resp *list.ListResourceSchemaResponse) {
	resp.Schema = listschema.Schema{
		Description: "List all rules in the Workshop instance.",
		Attributes:  map[string]listschema.Attribute{},
	}
}

func (r *RuleResource) List(ctx context.Context, req list.ListRequest, stream *list.ListResultsStream) {
	stream.Results = func(push func(list.ListResult) bool) {
		rules, err := collectPages(func(page int) ([]*apipb.Rule, bool, error) {
			ret, err := r.client.ListRules(ctx, apipb.ListRulesRequest_builder{
				PageSize: proto.Int32(int32(listPageSize)),
				Page:     proto.Int32(int32(page)),
			}.Build())
			if err != nil {
				return nil, false, err
			}
			return ret.GetRules(), ret.GetMore(), nil
		}, func(rule *apipb.Rule) string {
			return rule.GetRuleId()
		})
		if err != nil {
			result := req.NewListResult(ctx)
			result.Diagnostics.AddError("Client Error", "Failed to list rules: "+err.Error())
			push(result)
			return
		}

		for _, rule := range rules {
			result := req.NewListResult(ctx)
			result.DisplayName = fmt.Sprintf("%s %s", rule.GetRuleType().String(), rule.GetIdentifier())

			result.Diagnostics.Append(result.Identity.Set(ctx, RuleIdentityModel{
				Id: types.StringValue(rule.GetRuleId()),
			})...)

			if req.IncludeResource {
				model := RuleResourceModel{
					Id:         types.StringValue(rule.GetRuleId()),
					Identifier: types.StringValue(rule.GetIdentifier()),
					RuleType:   types.StringValue(rule.GetRuleType().String()),
					Policy:     types.StringValue(rule.GetPolicy().String()),
					Tag:        types.StringValue(rule.GetTag()),
				}

				if rule.GetBlockReason() != apipb.Rule_BLOCK_REASON_UNSPECIFIED {
					model.BlockReason = types.StringValue(utils.ShortEnum(rule.GetBlockReason().String(), blockReasonPrefix))
				}
				if rule.GetComment() != "" {
					model.Comment = types.StringValue(rule.GetComment())
				}
				if rule.GetCustomMsg() != "" {
					model.CustomMsg = types.StringValue(rule.GetCustomMsg())
				}
				if rule.GetCustomUrl() != "" {
					model.CustomURL = types.StringValue(rule.GetCustomUrl())
				}
				model.EventDetailButtonLabel = emptyStringToNull(rule.GetEventDetailButtonLabel())
				if rule.GetCelExpr() != "" {
					model.CELExpr = types.StringValue(rule.GetCelExpr())
				}
				if rule.GetSeatbeltPolicy() != "" {
					model.SeatbeltPolicy = types.StringValue(rule.GetSeatbeltPolicy())
				}

				result.Diagnostics.Append(result.Resource.Set(ctx, model)...)
			}

			if !push(result) {
				return
			}
		}
	}
}

// ruleReadFilter builds the filter string for the ListRules API call in Read.
// During import, only the ID is set, so we must avoid sending empty enum values
// (like rule_type) which the server would reject.
func ruleReadFilter(data RuleResourceModel) string {
	filter := fmt.Sprintf(`rule_id = "%s"`, data.Id.ValueString())
	if !data.RuleType.IsNull() && !data.RuleType.IsUnknown() && data.RuleType.ValueString() != "" {
		filter += fmt.Sprintf(` OR (identifier = "%s" AND rule_type = "%s" AND tag = "%s")`,
			data.Identifier.ValueString(), data.RuleType.ValueString(), data.Tag.ValueString())
	}
	return filter
}
