package internal

import (
	"context"
	"os"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework/action"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/list"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// The provider, served by terraform-plugin-framework (see server.go). Up to
// v1.0.0 it was served by terraform-plugin-sdk/v2; the provider block, every
// resource schema, the state and the import IDs stayed the same
// (schema_compat_test.go checks the schemas, the *_UpgradeFromV100 tests the
// state).

var (
	_ provider.Provider                       = (*frameworkProvider)(nil)
	_ provider.ProviderWithActions            = (*frameworkProvider)(nil)
	_ provider.ProviderWithEphemeralResources = (*frameworkProvider)(nil)
	_ provider.ProviderWithListResources      = (*frameworkProvider)(nil)
)

// NewFrameworkProvider returns the provider.
func NewFrameworkProvider() provider.Provider {
	return &frameworkProvider{}
}

type frameworkProvider struct{}

type frameworkProviderModel struct {
	Endpoint       types.String `tfsdk:"endpoint"`
	User           types.String `tfsdk:"user"`
	Password       types.String `tfsdk:"password"`
	SkipSSLVerify  types.Bool   `tfsdk:"skip_ssl_verify"`
	CACertFile     types.String `tfsdk:"ca_cert_file"`
	CustomHeaders  types.Map    `tfsdk:"custom_headers"`
	MaxRetries     types.Int64  `tfsdk:"max_retries"`
	RequestTimeout types.String `tfsdk:"request_timeout"`
}

func (p *frameworkProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "wazuh"
}

// Schema is the provider block of v1.0.0 plus the connection settings added
// since. SDKv2 reported a required attribute with an environment default as
// optional while the variable was set; the framework schema does the same,
// and Configure takes the value from the variable.
func (p *frameworkProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	fromEnv := func(name string) bool { return os.Getenv(name) != "" }
	resp.Schema = schema.Schema{
		Description: "Manages a Wazuh server (4.14 and 5.0) through the Wazuh server API.",
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				Required:    !fromEnv("WAZUH_ENDPOINT"),
				Optional:    fromEnv("WAZUH_ENDPOINT"),
				Description: "Full URL of the Wazuh server API (e.g. https://wazuh.example.com:55000). Can be set with WAZUH_ENDPOINT.",
				Validators:  []validator.String{httpURLValidator{}},
			},
			"user": schema.StringAttribute{
				Required:    !fromEnv("WAZUH_USER"),
				Optional:    fromEnv("WAZUH_USER"),
				Sensitive:   true,
				Description: "Wazuh API user. Can be set with WAZUH_USER.",
			},
			"password": schema.StringAttribute{
				Required:    !fromEnv("WAZUH_PASSWORD"),
				Optional:    fromEnv("WAZUH_PASSWORD"),
				Sensitive:   true,
				Description: "Password of the Wazuh API user. Can be set with WAZUH_PASSWORD.",
			},
			"skip_ssl_verify": schema.BoolAttribute{
				Optional:    true,
				Description: "Skip the verification of the API's TLS certificate (self-signed certificates). Can be set with WAZUH_SKIP_SSL_VERIFY. Defaults to false.",
			},
			"ca_cert_file": schema.StringAttribute{
				Optional:    true,
				Description: "Path to a PEM file with the CA certificate(s) that signed the API's TLS certificate, instead of skipping the verification. Can be set with WAZUH_CA_CERT_FILE.",
			},
			"custom_headers": schema.MapAttribute{
				Optional:    true,
				ElementType: types.StringType,
				Description: "Headers added to every request (e.g. for an authenticating proxy in front of the API).",
			},
			"max_retries": schema.Int64Attribute{
				Optional:   true,
				Validators: []validator.Int64{int64validator.Between(0, 10)},
				Description: "How many times a request that failed transiently is retried, with exponential backoff (1s, 2s, 4s, ...). " +
					"Only retries that cannot apply a change twice are made: a refused connection, the rate limiter (429) and " +
					"\"daemons not ready\" (500, Wazuh error 1017, while the manager restarts) for any method, 503 for GET/PUT/DELETE, " +
					"and 502/504 or a dropped connection for GET only. 0 disables retries. Can be set with WAZUH_MAX_RETRIES. Defaults to 5.",
			},
			"request_timeout": schema.StringAttribute{
				Optional:   true,
				Validators: []validator.String{durationValidator{}},
				Description: "Time limit of a single request, as a Go duration (e.g. \"2m\"). Empty (the default) sets no limit; " +
					"requests are still cancelled when the Terraform operation is. Can be set with WAZUH_REQUEST_TIMEOUT.",
			},
		},
	}
}

const defaultMaxRetries = 5

// Configure applies the environment defaults (WAZUH_*) and hands every
// resource and data source the shared *APIClient.
func (p *frameworkProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var m frameworkProviderModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	cfg := providerConfig{
		Endpoint:       stringOrEnv(m.Endpoint, "WAZUH_ENDPOINT"),
		User:           stringOrEnv(m.User, "WAZUH_USER"),
		Password:       stringOrEnv(m.Password, "WAZUH_PASSWORD"),
		CACertFile:     stringOrEnv(m.CACertFile, "WAZUH_CA_CERT_FILE"),
		RequestTimeout: stringOrEnv(m.RequestTimeout, "WAZUH_REQUEST_TIMEOUT"),
		SkipSSLVerify:  m.SkipSSLVerify.ValueBool(),
		MaxRetries:     defaultMaxRetries,
	}
	if m.SkipSSLVerify.IsNull() {
		cfg.SkipSSLVerify, _ = strconv.ParseBool(os.Getenv("WAZUH_SKIP_SSL_VERIFY"))
	}
	if !m.MaxRetries.IsNull() {
		cfg.MaxRetries = int(m.MaxRetries.ValueInt64())
	} else if v, err := strconv.Atoi(os.Getenv("WAZUH_MAX_RETRIES")); err == nil && v >= 0 {
		cfg.MaxRetries = v
	}
	if !m.CustomHeaders.IsNull() && !m.CustomHeaders.IsUnknown() {
		resp.Diagnostics.Append(m.CustomHeaders.ElementsAs(ctx, &cfg.CustomHeaders, false)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	for name, value := range map[string]string{"endpoint": cfg.Endpoint, "user": cfg.User, "password": cfg.Password} {
		if value == "" {
			resp.Diagnostics.AddError("Missing Wazuh "+name, "Set \""+name+"\" in the provider block or the matching WAZUH_* environment variable.")
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}

	client, err := newAPIClient(ctx, cfg)
	if err != nil {
		resp.Diagnostics.AddError("Unable to configure the Wazuh client", err.Error())
		return
	}
	resp.ResourceData = client
	resp.DataSourceData = client
	resp.ActionData = client
	resp.EphemeralResourceData = client
	resp.ListResourceData = client
}

func stringOrEnv(v types.String, env string) string {
	if !v.IsNull() && !v.IsUnknown() {
		return v.ValueString()
	}
	return os.Getenv(env)
}

func (p *frameworkProvider) Resources(_ context.Context) []func() resource.Resource {
	return frameworkResources
}

func (p *frameworkProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return frameworkDataSources
}

func (p *frameworkProvider) Actions(_ context.Context) []func() action.Action {
	return frameworkActionsFromResources()
}

func (p *frameworkProvider) ListResources(_ context.Context) []func() list.ListResource {
	return frameworkListResources
}

func (p *frameworkProvider) EphemeralResources(_ context.Context) []func() ephemeral.EphemeralResource {
	return frameworkEphemeralResources
}
