// Copyright 2025 North Pole Security, Inc.

// Package provider is the NPS provider
package provider

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/list"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/northpolesec/terraform-provider-nps/internal/auth"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	apipb "buf.build/gen/go/northpolesec/workshop-api/grpc/go/workshop/v1/workshopv1grpc"
)

// Ensure ScaffoldingProvider satisfies various provider interfaces.
var _ provider.Provider = &NPSProvider{}
var _ provider.ProviderWithListResources = &NPSProvider{}

// NPSProvider defines the provider implementation.
type NPSProvider struct {
	// version is set to the provider version on release, "dev" when the
	// provider is built and ran locally, and "test" when running acceptance
	// testing.
	version string
}

// NPSProviderModel describes the provider data model.
type NPSProviderModel struct {
	Endpoint        types.String `tfsdk:"endpoint"`
	APIKey          types.String `tfsdk:"api_key"`
	TagOrderMaxSize types.Int64  `tfsdk:"tag_order_max_size"`
}

type NPSProviderResourceData struct {
	Client          apipb.WorkshopServiceClient
	TagOrderMaxSize int64
}

const defaultTagOrderMaxSize int64 = 25

func configuredTagOrderMaxSize(value types.Int64) int64 {
	if value.IsNull() || value.IsUnknown() {
		return defaultTagOrderMaxSize
	}
	return value.ValueInt64()
}

func (p *NPSProvider) Metadata(ctx context.Context, req provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "nps"
	resp.Version = p.version
}

func (p *NPSProvider) Schema(ctx context.Context, req provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				MarkdownDescription: "The base URL for the Workshop instance. Can also be supplied using the `WORKSHOP_ENDPOINT` environment variable. `NPS_ENDPOINT` remains available as a deprecated fallback.",
				Optional:            true,
			},
			"api_key": schema.StringAttribute{
				MarkdownDescription: "The API key to use. Can also be supplied using the `WORKSHOP_API_KEY` environment variable. If no API key is provided, the provider will attempt to use a stored short-lived user token.",
				Optional:            true,
				Sensitive:           true,
			},
			"tag_order_max_size": schema.Int64Attribute{
				MarkdownDescription: "Maximum number of tags accepted by `nps_workshop_tag_order`. Defaults to `25`; set this only when the Workshop tenant is configured with a different limit.",
				Optional:            true,
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
				},
			},
		},
	}
}

// resolveEndpoint applies the provider's endpoint precedence. Explicit
// configuration wins over environment variables, and WORKSHOP_ENDPOINT wins
// over the deprecated NPS_ENDPOINT alias.
func resolveEndpoint(configured string) (endpoint string, usedDeprecatedEnv bool) {
	if configured != "" {
		return configured, false
	}
	if endpoint := os.Getenv("WORKSHOP_ENDPOINT"); endpoint != "" {
		return endpoint, false
	}
	if endpoint := os.Getenv("NPS_ENDPOINT"); endpoint != "" {
		return endpoint, true
	}
	return "", false
}

func (p *NPSProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var data NPSProviderModel

	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Validate endpoint.
	endpoint, usedDeprecatedEndpointEnv := resolveEndpoint(data.Endpoint.ValueString())
	if endpoint == "" {
		resp.Diagnostics.AddError("NPS Provider configuration error", "endpoint (or WORKSHOP_ENDPOINT environment variable) must be set")
		return
	}
	if usedDeprecatedEndpointEnv {
		resp.Diagnostics.AddWarning(
			"NPS_ENDPOINT is deprecated",
			"Set WORKSHOP_ENDPOINT instead. NPS_ENDPOINT remains a fallback for compatibility.",
		)
	}

	// Get the necessary auth call option.
	rpcCreds, err := auth.APIKeyOrToken(ctx, data.APIKey.ValueString(), endpoint)
	if err != nil {
		resp.Diagnostics.AddError("NPS Provider Authentication error", err.Error())
		return
	}

	opts := []grpc.DialOption{grpc.WithPerRPCCredentials(rpcCreds)}

	// If the endpoint is localhost, allow an insecure connection.
	// Otherwise ensure TLS is used.
	if auth.IsLocalhostEndpoint(endpoint) {
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	} else {
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{})))
	}

	// Create a new gRPC client for Workshop
	conn, err := grpc.NewClient(fmt.Sprintf("dns:%s", endpoint), opts...)
	if err != nil {
		resp.Diagnostics.AddError("NPS Provider configuration error", fmt.Sprintf("Failed to connect to endpoint: %v", err))
		return
	}
	client := apipb.NewWorkshopServiceClient(conn)

	providerData := &NPSProviderResourceData{
		Client:          client,
		TagOrderMaxSize: configuredTagOrderMaxSize(data.TagOrderMaxSize),
	}

	resp.DataSourceData = client
	resp.ResourceData = providerData
	resp.ListResourceData = providerData
}

func (p *NPSProvider) Resources(ctx context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewAISessionSettingsResource,
		NewAPIKeyResource,
		NewAPIKeyCIDRSettingsResource,
		NewApprovalWorkflowSettingsResource,
		NewAutoUpdateSettingsResource,
		NewChatSettingsResource,
		NewDirectorySettingsResource,
		NewExportConfigSettingsResource,
		NewFileAccessRuleResource,
		NewGroupResource,
		NewMCPServerSettingsResource,
		NewMPASettingsResource,
		NewNetworkFlowRuleResource,
		NewPackageRuleResource,
		NewRiskEngineSettingsResource,
		NewRulePackSubscriptionResource,
		NewRuleResource,
		NewSignalResource,
		NewSyncAuthSettingsResource,
		NewSyncSettingsResource,
		NewTagResource,
		NewTagOrderResource,
		NewWebhookSettingsResource,
	}
}

func (p *NPSProvider) ListResources(ctx context.Context) []func() list.ListResource {
	return []func() list.ListResource{
		NewAPIKeyListResource,
		NewFileAccessRuleListResource,
		NewNetworkFlowRuleListResource,
		NewPackageRuleListResource,
		NewRulePackSubscriptionListResource,
		NewRuleListResource,
		NewSignalListResource,
		NewTagListResource,
	}
}

func (p *NPSProvider) DataSources(ctx context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{}
}

func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &NPSProvider{
			version: version,
		}
	}
}
