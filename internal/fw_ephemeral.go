package internal

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// The ephemeral resources (Terraform 1.10+, OpenTofu 1.11+): secrets that
// exist for one run and are written neither to the plan nor to the state.

// ephemeralBase is the configured client every ephemeral resource needs.
type ephemeralBase struct{ client *APIClient }

func (e *ephemeralBase) Configure(_ context.Context, req ephemeral.ConfigureRequest, resp *ephemeral.ConfigureResponse) {
	e.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (e *ephemeralBase) ephemeralClient(diags *diag.Diagnostics) *APIClient {
	if e.client == nil {
		diags.AddError("Provider not configured", "The Wazuh provider has not been configured yet, so the ephemeral resource cannot be opened.")
	}
	return e.client
}

// ephemeralPrivateKey is the private data key under which an ephemeral
// resource remembers, between Open and Close, what Close has to undo.
const ephemeralPrivateKey = "close"

type privateSetter interface {
	SetKey(context.Context, string, []byte) diag.Diagnostics
}

type privateGetter interface {
	GetKey(context.Context, string) ([]byte, diag.Diagnostics)
}

func setEphemeralPrivate(ctx context.Context, p privateSetter, v any, diags *diag.Diagnostics) {
	raw, err := json.Marshal(v)
	if err != nil {
		diags.AddError("Failed to save private data", err.Error())
		return
	}
	diags.Append(p.SetKey(ctx, ephemeralPrivateKey, raw)...)
}

func getEphemeralPrivate(ctx context.Context, p privateGetter, v any, diags *diag.Diagnostics) bool {
	if p == nil {
		return false
	}
	raw, d := p.GetKey(ctx, ephemeralPrivateKey)
	diags.Append(d...)
	if d.HasError() || len(raw) == 0 {
		return false
	}
	if err := json.Unmarshal(raw, v); err != nil {
		diags.AddError("Failed to read private data", err.Error())
		return false
	}
	return true
}

// --- ephemeral wazuh_api_token -----------------------------------------------

var _ ephemeral.EphemeralResourceWithConfigure = (*apiTokenEphemeral)(nil)

func newAPITokenEphemeral() ephemeral.EphemeralResource { return &apiTokenEphemeral{} }

type apiTokenEphemeral struct{ ephemeralBase }

type apiTokenModel struct {
	User        types.String `tfsdk:"user"`
	Password    types.String `tfsdk:"password"`
	AuthContext types.String `tfsdk:"auth_context"`
	Token       types.String `tfsdk:"token"`
	ExpiresAt   types.String `tfsdk:"expires_at"`
}

func (e *apiTokenEphemeral) Metadata(_ context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_api_token"
}

func (e *apiTokenEphemeral) Schema(_ context.Context, _ ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Logs in to the Wazuh API (POST /security/user/authenticate) and returns a JWT for other tools of the run (for " +
			"example an http data source or a script), without writing it to the plan or the state. With auth_context it logs in with " +
			"an authorization context (POST /security/user/authenticate/run_as), which maps to roles through the security rules; the " +
			"user needs allow_run_as. The token expires after auth_token_exp_timeout (wazuh_security_config).",
		Attributes: map[string]schema.Attribute{
			"user":     schema.StringAttribute{Optional: true, Description: "API user to log in as. Omit for the provider's user."},
			"password": schema.StringAttribute{Optional: true, Sensitive: true, Description: "Password of user. Omit for the provider's user."},
			"auth_context": schema.StringAttribute{
				Optional:    true,
				Description: "Authorization context as JSON (use jsonencode()), e.g. {\"department\": \"security\"}; it selects the roles whose security rules match it.",
				Validators:  []validator.String{jsonValidator{}},
			},
			"token":      schema.StringAttribute{Computed: true, Sensitive: true, Description: "The JWT; send it as Authorization: Bearer <token>."},
			"expires_at": schema.StringAttribute{Computed: true, Description: "Expiry time of the token (RFC 3339)."},
		},
	}
}

func (e *apiTokenEphemeral) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var m apiTokenModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	c := e.ephemeralClient(&resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	user, password := m.User.ValueString(), m.Password.ValueString()
	if user == "" {
		user, password = c.auth.user, c.auth.password
	}
	p := authenticatePath
	var body []byte
	if ctxJSON := m.AuthContext.ValueString(); ctxJSON != "" {
		p += "/run_as"
		body = []byte(ctxJSON)
	}
	token, err := login(ctx, c, p, user, password, body)
	if err != nil {
		resp.Diagnostics.AddError("Unable to log in to the Wazuh API", err.Error())
		return
	}
	m.Token = types.StringValue(token)
	m.ExpiresAt = types.StringValue("")
	if exp, ok := jwtExpiry(token); ok {
		m.ExpiresAt = types.StringValue(exp.UTC().Format(time.RFC3339))
	}
	resp.Diagnostics.Append(resp.Result.Set(ctx, &m)...)
}

// login authenticates with basic auth at path (with an authorization context
// as body for run_as) and returns the token.
func login(ctx context.Context, c *APIClient, p, user, password string, body []byte) (string, error) {
	var reader io.Reader = http.NoBody
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint+p, reader)
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(user, password)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.auth.login.Do(req)
	if err != nil {
		return "", fmt.Errorf("POST %s: %w", p, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", newAPIError(http.MethodPost, p, resp.StatusCode, data)
	}
	var out struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Data.Token == "" {
		return "", fmt.Errorf("POST %s returned no token", p)
	}
	return out.Data.Token, nil
}

// jwtExpiry reads the exp claim of a JWT (without checking its signature).
func jwtExpiry(token string) (time.Time, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Exp == 0 {
		return time.Time{}, false
	}
	return time.Unix(claims.Exp, 0), true
}

// --- ephemeral wazuh_agent_key -----------------------------------------------

var _ ephemeral.EphemeralResourceWithConfigure = (*agentKeyEphemeral)(nil)

func newAgentKeyEphemeral() ephemeral.EphemeralResource { return &agentKeyEphemeral{} }

type agentKeyEphemeral struct{ ephemeralBase }

type agentKeyEphemeralModel struct {
	AgentID types.String `tfsdk:"agent_id"`
	Key     types.String `tfsdk:"key"`
}

func (e *agentKeyEphemeral) Metadata(_ context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_key"
}

func (e *agentKeyEphemeral) Schema(_ context.Context, _ ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Reads the key of an agent (GET /agents/{agent_id}/key) for one run, e.g. to pass it to the machine that runs the " +
			"agent, without writing it to the plan or the state (the data source wazuh_agent_key stores it). Wazuh 5.0 allows it to " +
			"administrators only (agent:read_secrets).",
		Attributes: map[string]schema.Attribute{
			"agent_id": schema.StringAttribute{Required: true, Description: "ID of the agent."},
			"key":      schema.StringAttribute{Computed: true, Sensitive: true, Description: "Key of the agent."},
		},
	}
}

func (e *agentKeyEphemeral) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var m agentKeyEphemeralModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	c := e.ephemeralClient(&resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	key, err := readAgentKey(ctx, c, m.AgentID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Unable to read the key of agent "+m.AgentID.ValueString(), err.Error())
		return
	}
	m.Key = types.StringValue(key)
	resp.Diagnostics.Append(resp.Result.Set(ctx, &m)...)
}

// --- ephemeral wazuh_enrollment_token ----------------------------------------

var (
	_ ephemeral.EphemeralResourceWithConfigure = (*enrollmentTokenEphemeral)(nil)
	_ ephemeral.EphemeralResourceWithClose     = (*enrollmentTokenEphemeral)(nil)
)

func newEnrollmentTokenEphemeral() ephemeral.EphemeralResource { return &enrollmentTokenEphemeral{} }

type enrollmentTokenEphemeral struct{ ephemeralBase }

type enrollmentTokenEphemeralModel struct {
	Address       types.String `tfsdk:"address"`
	TTL           types.String `tfsdk:"ttl"`
	MaxUses       types.Int64  `tfsdk:"max_uses"`
	Description   types.String `tfsdk:"description"`
	RevokeOnClose types.Bool   `tfsdk:"revoke_on_close"`
	ID            types.String `tfsdk:"id"`
	Token         types.String `tfsdk:"token"`
	Expires       types.String `tfsdk:"expires"`
}

func (e *enrollmentTokenEphemeral) Metadata(_ context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_enrollment_token"
}

func (e *enrollmentTokenEphemeral) Schema(_ context.Context, _ ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Mints an agent enrollment token (POST /agents/enrollment-tokens, Wazuh 5.0) without writing it to the plan or the " +
			"state, e.g. for the user data of a machine Terraform creates in the same run. The token stays valid until its ttl or " +
			"max_uses runs out; set revoke_on_close to revoke it when the run ends.",
		Attributes: map[string]schema.Attribute{
			"address":         schema.StringAttribute{Required: true, Description: "Name or IP the agents connect to; it must be in the certificate of the HTTPS agent listener."},
			"ttl":             schema.StringAttribute{Optional: true, Description: "Lifetime of the token (e.g. \"1h\"). Wazuh defaults to 30 days; keep it short for a token used once."},
			"max_uses":        schema.Int64Attribute{Optional: true, Description: "Number of enrollments the token allows. 0 or unset means unlimited."},
			"description":     schema.StringAttribute{Optional: true, Description: "Free text shown when listing the tokens."},
			"revoke_on_close": schema.BoolAttribute{Optional: true, Description: "Revoke the token when the run ends (only when the agents enroll during the run). Defaults to false."},
			"id":              schema.StringAttribute{Computed: true, Description: "Token ID."},
			"token":           schema.StringAttribute{Computed: true, Sensitive: true, Description: "Token text the agent enrolls with."},
			"expires":         schema.StringAttribute{Computed: true, Description: "Expiry time of the token."},
		},
	}
}

func (e *enrollmentTokenEphemeral) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var m enrollmentTokenEphemeralModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	c := e.ephemeralClient(&resp.Diagnostics)
	if resp.Diagnostics.HasError() || !requireWazuh5(ctx, c, "ephemeral.wazuh_enrollment_token", &resp.Diagnostics) {
		return
	}
	body := map[string]any{"address": m.Address.ValueString()}
	for k, v := range map[string]types.String{"ttl": m.TTL, "description": m.Description} {
		if v.ValueString() != "" {
			body[k] = v.ValueString()
		}
	}
	if !m.MaxUses.IsNull() {
		body["max_uses"] = m.MaxUses.ValueInt64()
	}
	var out struct {
		Data wazuhEnrollmentToken `json:"data"`
	}
	if err := doJSON(ctx, c, http.MethodPost, "/agents/enrollment-tokens", nil, body, &out); err != nil {
		resp.Diagnostics.AddError("Unable to mint the enrollment token", err.Error())
		return
	}
	if m.RevokeOnClose.ValueBool() {
		setEphemeralPrivate(ctx, resp.Private, out.Data.ID, &resp.Diagnostics)
	}
	m.ID, m.Token, m.Expires = types.StringValue(out.Data.ID), types.StringValue(out.Data.Token), types.StringValue(out.Data.Expires)
	resp.Diagnostics.Append(resp.Result.Set(ctx, &m)...)
}

func (e *enrollmentTokenEphemeral) Close(ctx context.Context, req ephemeral.CloseRequest, resp *ephemeral.CloseResponse) {
	var id string
	if !getEphemeralPrivate(ctx, req.Private, &id, &resp.Diagnostics) {
		return
	}
	c := e.ephemeralClient(&resp.Diagnostics)
	if c == nil {
		return
	}
	_, err := doRequest(ctx, c, http.MethodDelete, "/agents/enrollment-tokens/"+pathEscape(id), nil, "", nil)
	if err != nil && !isAPINotFound(err) {
		resp.Diagnostics.AddError("Unable to revoke the enrollment token", fmt.Sprintf("token %s stays valid until its ttl: %s", id, err))
	}
}
