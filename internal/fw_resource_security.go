package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// The RBAC resources: users, roles, policies, security rules and the
// security configuration.

// wazuhSecurityItem is an item of GET /security/users|roles|policies|rules.
type wazuhSecurityItem struct {
	ID         json.Number     `json:"id"`
	Name       string          `json:"name"`
	Username   string          `json:"username"`
	AllowRunAs bool            `json:"allow_run_as"`
	Policy     json.RawMessage `json:"policy"`
	Rule       json.RawMessage `json:"rule"`
	Roles      []int64         `json:"roles"`
	Policies   []int64         `json:"policies"`
	Rules      []int64         `json:"rules"`
	Users      []int64         `json:"users"`
}

// readSecurityItem returns nil when the object does not exist.
func readSecurityItem(ctx context.Context, c *APIClient, collection, idParam, id string) (*wazuhSecurityItem, error) {
	out, err := doWazuh[wazuhSecurityItem](ctx, c, http.MethodGet, "/security/"+collection, values(idParam, id), nil)
	if isAPINotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for i := range out.Data.AffectedItems {
		if out.Data.AffectedItems[i].ID.String() == id {
			return &out.Data.AffectedItems[i], nil
		}
	}
	return nil, nil
}

// findSecurityID looks an object up by its name (or username) when a create
// answer did not carry the ID.
func findSecurityID(ctx context.Context, c *APIClient, collection, name string) (string, error) {
	items, err := listAll[wazuhSecurityItem](ctx, c, "/security/"+collection, values("search", name))
	if err != nil {
		return "", err
	}
	var ids []string
	for _, it := range items {
		if it.Name == name || it.Username == name {
			ids = append(ids, it.ID.String())
		}
	}
	switch len(ids) {
	case 0:
		return "", fmt.Errorf("no %s named %q found after creating it", collection, name)
	case 1:
		return ids[0], nil
	}
	return "", fmt.Errorf("several %s named %q exist; names must be unique", collection, name)
}

// --- wazuh_role, wazuh_policy, wazuh_security_rule ---------------------------

// securityObjectResource implements the named RBAC objects: a role (name
// only), a policy (name + policy JSON) or a security rule (name + rule JSON).
type securityObjectResource struct {
	typeName   string // "role", "policy", "security_rule"
	collection string // "roles", "policies", "rules"
	idParam    string // "role_ids", ...
	idAttr     string // "role_id", ...
	bodyField  string // "", "policy", "rule"
	what       string
	client     *APIClient
}

var (
	_ resource.ResourceWithConfigure   = (*securityObjectResource)(nil)
	_ resource.ResourceWithImportState = (*securityObjectResource)(nil)
)

func newRoleResource() resource.Resource {
	return &securityObjectResource{typeName: "role", collection: "roles", idParam: "role_ids", idAttr: "role_id", what: "role"}
}

func newPolicyResource() resource.Resource {
	return &securityObjectResource{typeName: "policy", collection: "policies", idParam: "policy_ids", idAttr: "policy_id", bodyField: "policy", what: "policy"}
}

func newSecurityRuleResource() resource.Resource {
	return &securityObjectResource{typeName: "security_rule", collection: "rules", idParam: "rule_ids", idAttr: "rule_id", bodyField: "rule", what: "security rule"}
}

type securityObjectModel struct {
	ID       types.String `tfsdk:"id"`
	Name     types.String `tfsdk:"name"`
	Body     types.String // policy or rule, when the type has one
	ObjectID types.String
}

func (r *securityObjectResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + r.typeName
}

func (r *securityObjectResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	name := requiredString(fmt.Sprintf("Name of the %s, at most 64 characters. It must be unique.", r.what), false)
	name.Validators = []validator.String{stringvalidator.LengthBetween(1, 64)}
	attrs := map[string]schema.Attribute{
		"id":     idAttribute(fmt.Sprintf("Numeric ID of the %s.", r.what)),
		"name":   name,
		r.idAttr: stableString(fmt.Sprintf("Numeric ID of the %s (the same as id).", r.what)),
	}
	switch r.bodyField {
	case "policy":
		attrs["policy"] = jsonAttribute("Policy as a JSON document (use jsonencode()): {\"actions\": [...], \"resources\": [...], \"effect\": \"allow\" | \"deny\"}.")
	case "rule":
		attrs["rule"] = jsonAttribute("Rule as a JSON document (use jsonencode()) that maps authorization context to the role, e.g. {\"FIND\": {\"r'^auth[a-zA-Z]+$'\": [\"administrator\"]}}.")
	}
	resp.Schema = schema.Schema{
		Description: fmt.Sprintf("Manages an RBAC %s of the Wazuh API (/security/%s).", r.what, r.collection),
		Attributes:  attrs,
	}
}

func jsonAttribute(description string) schema.StringAttribute {
	return schema.StringAttribute{
		Required:      true,
		Description:   description + " A difference in key order or whitespace only is not a change.",
		Validators:    []validator.String{jsonValidator{}},
		PlanModifiers: []planmodifier.String{jsonSemanticEqual()},
	}
}

func (r *securityObjectResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

// get and set map the model to the attributes of the type.
func (r *securityObjectResource) get(ctx context.Context, src interface {
	GetAttribute(context.Context, path.Path, any) diag.Diagnostics
}, diags *diag.Diagnostics,
) *securityObjectModel {
	m := &securityObjectModel{}
	diags.Append(src.GetAttribute(ctx, path.Root("id"), &m.ID)...)
	diags.Append(src.GetAttribute(ctx, path.Root("name"), &m.Name)...)
	diags.Append(src.GetAttribute(ctx, path.Root(r.idAttr), &m.ObjectID)...)
	if r.bodyField != "" {
		diags.Append(src.GetAttribute(ctx, path.Root(r.bodyField), &m.Body)...)
	}
	return m
}

func (r *securityObjectResource) set(ctx context.Context, dst interface {
	SetAttribute(context.Context, path.Path, any) diag.Diagnostics
}, m *securityObjectModel, diags *diag.Diagnostics,
) {
	diags.Append(dst.SetAttribute(ctx, path.Root("id"), m.ID)...)
	diags.Append(dst.SetAttribute(ctx, path.Root("name"), m.Name)...)
	diags.Append(dst.SetAttribute(ctx, path.Root(r.idAttr), m.ObjectID)...)
	if r.bodyField != "" {
		diags.Append(dst.SetAttribute(ctx, path.Root(r.bodyField), m.Body)...)
	}
}

func (r *securityObjectResource) payload(m *securityObjectModel, diags *diag.Diagnostics) map[string]any {
	body := map[string]any{"name": strings.TrimSpace(m.Name.ValueString())}
	if r.bodyField != "" {
		var doc any
		if err := json.Unmarshal([]byte(m.Body.ValueString()), &doc); err != nil {
			diags.AddAttributeError(path.Root(r.bodyField), "Invalid JSON", err.Error())
			return nil
		}
		body[r.bodyField] = doc
	}
	return body
}

func (r *securityObjectResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	plan := r.get(ctx, req.Plan, &resp.Diagnostics)
	body := r.payload(plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	name := plan.Name.ValueString()
	out, err := doWazuhStrict[wazuhSecurityItem](ctx, r.client, http.MethodPost, "/security/"+r.collection, nil, body)
	if err != nil {
		resp.Diagnostics.AddError(fmt.Sprintf("Unable to create %s %s", r.what, name), err.Error())
		return
	}
	id := ""
	if len(out.Data.AffectedItems) == 1 {
		id = out.Data.AffectedItems[0].ID.String()
	}
	if id == "" {
		if id, err = findSecurityID(ctx, r.client, r.collection, name); err != nil {
			resp.Diagnostics.AddError(fmt.Sprintf("Unable to find the created %s %s", r.what, name), err.Error())
			return
		}
	}
	plan.ID = types.StringValue(id)
	plan.ObjectID = types.StringValue(id)
	r.set(ctx, &resp.State, plan, &resp.Diagnostics)
}

func (r *securityObjectResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	state := r.get(ctx, req.State, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()
	item, err := readSecurityItem(ctx, r.client, r.collection, r.idParam, id)
	if err != nil {
		resp.Diagnostics.AddError(fmt.Sprintf("Unable to read %s %s", r.what, id), err.Error())
		return
	}
	if item == nil {
		resp.State.RemoveResource(ctx)
		return
	}
	state.Name = types.StringValue(item.Name)
	state.ObjectID = types.StringValue(id)
	if r.bodyField != "" {
		raw := item.Policy
		if r.bodyField == "rule" {
			raw = item.Rule
		}
		if normalized, err := normalizeJSON(string(raw)); err == nil {
			state.Body = keepStateJSON(state.Body, normalized)
		}
	}
	r.set(ctx, &resp.State, state, &resp.Diagnostics)
}

func (r *securityObjectResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	plan := r.get(ctx, req.Plan, &resp.Diagnostics)
	body := r.payload(plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	id := plan.ID.ValueString()
	if _, err := doWazuhStrict[any](ctx, r.client, http.MethodPut, "/security/"+r.collection+"/"+pathEscape(id), nil, body); err != nil {
		resp.Diagnostics.AddError(fmt.Sprintf("Unable to update %s %s", r.what, id), err.Error())
		return
	}
	r.set(ctx, &resp.State, plan, &resp.Diagnostics)
}

func (r *securityObjectResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	state := r.get(ctx, req.State, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()
	_, err := doWazuhStrict[any](ctx, r.client, http.MethodDelete, "/security/"+r.collection, values(r.idParam, id), nil)
	if err != nil && !isAPINotFound(err) {
		resp.Diagnostics.AddError(fmt.Sprintf("Unable to delete %s %s", r.what, id), err.Error())
	}
}

func (r *securityObjectResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(r.idAttr), req.ID)...)
}

// --- wazuh_user --------------------------------------------------------------

var (
	_ resource.ResourceWithConfigure   = (*userResource)(nil)
	_ resource.ResourceWithImportState = (*userResource)(nil)
)

func newUserResource() resource.Resource { return &userResource{} }

type userResource struct{ client *APIClient }

type userModel struct {
	ID                types.String `tfsdk:"id"`
	Username          types.String `tfsdk:"username"`
	Password          types.String `tfsdk:"password"`
	PasswordWO        types.String `tfsdk:"password_wo"`
	PasswordWOVersion types.Int64  `tfsdk:"password_wo_version"`
	AllowRunAs        types.Bool   `tfsdk:"allow_run_as"`
	UserID            types.String `tfsdk:"user_id"`
}

func (r *userResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_user"
}

func (r *userResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	username := requiredString("Name of the API user, 4 to 64 characters. Changing it replaces the user.", true)
	username.Validators = []validator.String{stringvalidator.LengthBetween(4, 64)}
	resp.Schema = schema.Schema{
		Description: "Manages a user of the Wazuh API (/security/users). Assign roles with wazuh_role_user.",
		Attributes: map[string]schema.Attribute{
			"id":       idAttribute("Numeric ID of the user."),
			"username": username,
			"password": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				Description: "Password of the user, required to create it. Changing it changes the password. Wazuh requires 8 to 64 characters " +
					"with upper and lower case letters, a digit and a symbol on 4.x, and 12 to 64 characters with a letter and a digit on 5.0. " +
					"The API never returns it, so a change made outside Terraform is not detected.",
			},
			// Write-only values never reach the state, so they are not
			// Sensitive: a new sensitive attribute would plan an update of
			// every state written by v1.0.0 under -refresh=false.
			"password_wo": schema.StringAttribute{
				Optional:  true,
				WriteOnly: true,
				Description: "Password of the user, kept out of the plan and the state (Terraform 1.11+). Use it instead of password; " +
					"change password_wo_version to send a new one.",
				Validators: []validator.String{stringvalidator.ConflictsWith(path.MatchRoot("password"))},
			},
			"password_wo_version": schema.Int64Attribute{
				Optional:    true,
				Description: "Version of password_wo: changing it sends the password_wo of the configuration as the new password.",
			},
			"allow_run_as": schema.BoolAttribute{
				Optional:      true,
				Computed:      true,
				Description:   "Whether the user may log in with an authorization context (POST /security/user/authenticate/run_as), which the Wazuh dashboard uses. Omit to keep the value Wazuh gives the user (false for new users).",
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"user_id": stableString("Numeric ID of the user (the same as id)."),
		},
	}
}

func (r *userResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (r *userResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan userModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	username := strings.TrimSpace(plan.Username.ValueString())
	password := plan.Password.ValueString()
	if password == "" {
		password = writeOnlyConfigString(ctx, req.Config, path.Root("password_wo"), &resp.Diagnostics)
	}
	if password == "" {
		resp.Diagnostics.AddAttributeError(path.Root("password"), "Missing password", "A password (password or password_wo) is required to create a Wazuh API user.")
		return
	}
	out, err := doWazuhStrict[wazuhSecurityItem](ctx, r.client, http.MethodPost, "/security/users", nil,
		map[string]string{"username": username, "password": password})
	if err != nil {
		resp.Diagnostics.AddError("Unable to create user "+username, err.Error())
		return
	}
	id := ""
	if len(out.Data.AffectedItems) == 1 {
		id = out.Data.AffectedItems[0].ID.String()
	}
	if id == "" {
		if id, err = findSecurityID(ctx, r.client, "users", username); err != nil {
			resp.Diagnostics.AddError("Unable to find the created user "+username, err.Error())
			return
		}
	}
	plan.ID = types.StringValue(id)
	plan.UserID = types.StringValue(id)
	// The state records the user from here on, so a failure below does not
	// leave it unmanaged.
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)

	if !plan.AllowRunAs.IsUnknown() && plan.AllowRunAs.ValueBool() {
		if err := setRunAs(ctx, r.client, id, true); err != nil {
			resp.Diagnostics.AddError("Unable to set allow_run_as of user "+username, err.Error())
			return
		}
	}
	item, err := readSecurityItem(ctx, r.client, "users", "user_ids", id)
	if err != nil || item == nil {
		resp.Diagnostics.AddError("Unable to read the created user "+username, errText(err, "the user is missing"))
		return
	}
	plan.AllowRunAs = types.BoolValue(item.AllowRunAs)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func setRunAs(ctx context.Context, c *APIClient, id string, allow bool) error {
	_, err := doWazuhStrict[any](ctx, c, http.MethodPut, "/security/users/"+pathEscape(id)+"/run_as", values("allow_run_as", boolQuery(allow)), nil)
	return err
}

func (r *userResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state userModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()
	item, err := readSecurityItem(ctx, r.client, "users", "user_ids", id)
	if err != nil {
		resp.Diagnostics.AddError("Unable to read user "+id, err.Error())
		return
	}
	if item == nil {
		resp.State.RemoveResource(ctx)
		return
	}
	state.Username = types.StringValue(item.Username)
	state.UserID = types.StringValue(id)
	state.AllowRunAs = types.BoolValue(item.AllowRunAs)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *userResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state userModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()
	newPassword := ""
	switch {
	case !plan.PasswordWOVersion.Equal(state.PasswordWOVersion) && !plan.PasswordWOVersion.IsNull():
		newPassword = writeOnlyConfigString(ctx, req.Config, path.Root("password_wo"), &resp.Diagnostics)
		if newPassword == "" {
			resp.Diagnostics.AddAttributeError(path.Root("password_wo"), "Missing password", "password_wo_version changed without a password_wo.")
			return
		}
	case !plan.Password.Equal(state.Password) && plan.PasswordWOVersion.IsNull():
		if plan.Password.ValueString() == "" {
			resp.Diagnostics.AddAttributeError(path.Root("password"), "Missing password", "The password of a Wazuh API user cannot be removed, only changed.")
			return
		}
		newPassword = plan.Password.ValueString()
	}
	if newPassword != "" {
		if _, err := doWazuhStrict[any](ctx, r.client, http.MethodPut, "/security/users/"+pathEscape(id), nil,
			map[string]string{"password": newPassword}); err != nil {
			resp.Diagnostics.AddError("Unable to change the password of user "+id, err.Error())
			return
		}
	}
	if !plan.AllowRunAs.IsUnknown() && !plan.AllowRunAs.Equal(state.AllowRunAs) {
		if err := setRunAs(ctx, r.client, id, plan.AllowRunAs.ValueBool()); err != nil {
			resp.Diagnostics.AddError("Unable to set allow_run_as of user "+id, err.Error())
			return
		}
	}
	if plan.AllowRunAs.IsUnknown() {
		plan.AllowRunAs = state.AllowRunAs
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *userResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state userModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()
	_, err := doWazuhStrict[any](ctx, r.client, http.MethodDelete, "/security/users", values("user_ids", id), nil)
	if err != nil && !isAPINotFound(err) {
		resp.Diagnostics.AddError("Unable to delete user "+id, err.Error())
	}
}

func (r *userResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("user_id"), req.ID)...)
}

// --- wazuh_security_config ---------------------------------------------------

var (
	_ resource.ResourceWithConfigure   = (*securityConfigResource)(nil)
	_ resource.ResourceWithImportState = (*securityConfigResource)(nil)
)

func newSecurityConfigResource() resource.Resource { return &securityConfigResource{} }

type securityConfigResource struct{ client *APIClient }

type securityConfigModel struct {
	ID                  types.String `tfsdk:"id"`
	AuthTokenExpTimeout types.Int64  `tfsdk:"auth_token_exp_timeout"`
	RBACMode            types.String `tfsdk:"rbac_mode"`
}

const securityConfigID = "security_config"

func (r *securityConfigResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_security_config"
}

func (r *securityConfigResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages the security configuration of the Wazuh API (PUT/GET /security/config). Changing it revokes every API " +
			"token, the provider's included (it logs in again). Destroying the resource restores the defaults (DELETE /security/config). " +
			"Declare it once per Wazuh server.",
		Attributes: map[string]schema.Attribute{
			"id": idAttribute("Always \"security_config\"."),
			"auth_token_exp_timeout": schema.Int64Attribute{
				Optional:      true,
				Computed:      true,
				Description:   "Lifetime of the API tokens in seconds (at least 30). Omit to keep the current value.",
				Validators:    []validator.Int64{int64validator.AtLeast(30)},
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"rbac_mode": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				Description:   "RBAC mode: \"white\" (deny what the policies do not allow) or \"black\" (allow what they do not deny). Omit to keep the current value.",
				Validators:    []validator.String{stringvalidator.OneOf("white", "black")},
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *securityConfigResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (r *securityConfigResource) write(ctx context.Context, plan *securityConfigModel, diags *diag.Diagnostics) {
	body := map[string]any{}
	if !plan.AuthTokenExpTimeout.IsNull() && !plan.AuthTokenExpTimeout.IsUnknown() {
		body["auth_token_exp_timeout"] = plan.AuthTokenExpTimeout.ValueInt64()
	}
	if !plan.RBACMode.IsNull() && !plan.RBACMode.IsUnknown() && plan.RBACMode.ValueString() != "" {
		body["rbac_mode"] = plan.RBACMode.ValueString()
	}
	if len(body) > 0 {
		if _, err := doWazuhStrict[any](ctx, r.client, http.MethodPut, "/security/config", nil, body); err != nil {
			diags.AddError("Unable to update the security configuration", err.Error())
			return
		}
	}
	r.read(ctx, plan, diags)
	plan.ID = types.StringValue(securityConfigID)
}

func (r *securityConfigResource) read(ctx context.Context, m *securityConfigModel, diags *diag.Diagnostics) {
	var out struct {
		Data struct {
			AuthTokenExpTimeout int64  `json:"auth_token_exp_timeout"`
			RBACMode            string `json:"rbac_mode"`
		} `json:"data"`
	}
	if err := doJSON(ctx, r.client, http.MethodGet, "/security/config", nil, nil, &out); err != nil {
		diags.AddError("Unable to read the security configuration", err.Error())
		return
	}
	m.AuthTokenExpTimeout = types.Int64Value(out.Data.AuthTokenExpTimeout)
	m.RBACMode = types.StringValue(out.Data.RBACMode)
}

func (r *securityConfigResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan securityConfigModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.write(ctx, &plan, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	}
}

func (r *securityConfigResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state securityConfigModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.read(ctx, &state, &resp.Diagnostics)
	state.ID = types.StringValue(securityConfigID)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	}
}

func (r *securityConfigResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan securityConfigModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.write(ctx, &plan, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	}
}

func (r *securityConfigResource) Delete(ctx context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	if err := doJSON(ctx, r.client, http.MethodDelete, "/security/config", nil, nil, nil); err != nil {
		resp.Diagnostics.AddError("Unable to restore the default security configuration", err.Error())
	}
}

func (r *securityConfigResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), securityConfigID)...)
}

// --- wazuh_api_tokens_revoke -------------------------------------------------

type tokensRevokeModel struct {
	actionTriggers
	ID      types.String `tfsdk:"id"`
	Message types.String `tfsdk:"message"`
}

func newAPITokensRevokeResource() resource.Resource {
	return &actionResource[tokensRevokeModel]{spec: actionSpec[tokensRevokeModel]{
		name: "api_tokens_revoke",
		description: "Revokes every token of the Wazuh API (PUT /security/user/revoke), e.g. after a password leak: every client has to " +
			"log in again (the provider does so by itself). Use triggers to revoke again.",
		attributes: map[string]schema.Attribute{
			"id":       idAttribute("Time the tokens were revoked."),
			"triggers": triggersAttribute(),
			"message":  computedString("Message Wazuh returned for the request."),
		},
		run: func(ctx context.Context, c *APIClient, m *tokensRevokeModel, diags *diag.Diagnostics) {
			var out struct {
				Message string `json:"message"`
			}
			if err := doJSON(ctx, c, http.MethodPut, "/security/user/revoke", nil, nil, &out); err != nil {
				diags.AddError("Unable to revoke the API tokens", err.Error())
				return
			}
			m.Message = types.StringValue(out.Message)
			m.ID = types.StringValue(nowCompact())
		},
	}}
}
