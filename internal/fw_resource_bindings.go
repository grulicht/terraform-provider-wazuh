package internal

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// The relation resources: roles of a user, policies and security rules of a
// role, groups of agents. They manage the listed relations only (others made
// outside Terraform are left alone), read them back so a relation removed
// outside Terraform is planned again, and remove the listed ones on destroy.

func resultAttributesCode() map[string]schema.Attribute {
	return resultAttributes("items", true)
}

// setResultIfNull fills the result attributes of an imported relation.
func setResultIfNull(a *actionResultCode) {
	if a.Message.IsNull() || a.Message.IsUnknown() {
		a.Message = types.StringValue("")
	}
	if a.Timestamp.IsNull() || a.Timestamp.IsUnknown() {
		a.Timestamp = types.StringValue("")
	}
	for _, n := range []*types.Int64{&a.TotalAffected, &a.TotalFailed, &a.ErrorCode} {
		if n.IsNull() || n.IsUnknown() {
			*n = types.Int64Value(0)
		}
	}
}

// keepPresent keeps the wanted IDs that are in have, in the configured order.
func keepPresent(wanted []string, have []int64) []string {
	set := map[string]bool{}
	for _, h := range have {
		set[strconv.FormatInt(h, 10)] = true
	}
	out := make([]string, 0, len(wanted))
	for _, w := range wanted {
		if set[w] {
			out = append(out, w)
		}
	}
	return out
}

func parseIDList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseInt64List(s string) ([]int64, error) {
	var out []int64
	for _, p := range parseIDList(s) {
		n, err := strconv.ParseInt(p, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%q is not a number", p)
		}
		out = append(out, n)
	}
	return out, nil
}

func positionAttribute(description string, replace bool) schema.Int64Attribute {
	a := schema.Int64Attribute{Optional: true, Description: description}
	if replace {
		a.PlanModifiers = []planmodifier.Int64{int64planmodifier.RequiresReplace()}
	}
	return a
}

// --- wazuh_role_user ---------------------------------------------------------

var (
	_ resource.ResourceWithConfigure   = (*roleUserResource)(nil)
	_ resource.ResourceWithImportState = (*roleUserResource)(nil)
)

func newRoleUserResource() resource.Resource { return &roleUserResource{} }

type roleUserResource struct{ client *APIClient }

type roleUserModel struct {
	ID       types.String `tfsdk:"id"`
	UserID   types.String `tfsdk:"user_id"`
	RoleIDs  types.List   `tfsdk:"role_ids"`
	Position types.Int64  `tfsdk:"position"`
	actionResultCode
}

func (r *roleUserResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_role_user"
}

func (r *roleUserResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	roles := stringListAttribute("IDs of the roles the user gets. Changing the list adds and removes roles in place.", true, false)
	roles.Validators = []validator.List{listvalidator.SizeAtLeast(1)}
	resp.Schema = schema.Schema{
		Description: "Assigns roles to an API user (POST/DELETE /security/users/{user_id}/roles). Roles the user has besides " +
			"role_ids are left alone. Import with \"<user_id>:<role_id>,<role_id>\".",
		Attributes: mergeAttributes(map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "User and roles (<user_id>|<role_id>,<role_id>).",
			},
			"user_id":  requiredString("ID of the user.", true),
			"role_ids": roles,
			"position": positionAttribute("Position the roles are inserted at in the user's role list (order of evaluation). Omit to append them.", false),
		}, resultAttributesCode()),
	}
}

func (r *roleUserResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (r *roleUserResource) assign(ctx context.Context, m *roleUserModel, roles []string, diags *diag.Diagnostics) {
	q := values("role_ids", joinIDs(roles))
	if !m.Position.IsNull() && !m.Position.IsUnknown() {
		q.Set("position", strconv.FormatInt(m.Position.ValueInt64(), 10))
	}
	out, err := doWazuhStrict[any](ctx, r.client, http.MethodPost, "/security/users/"+pathEscape(m.UserID.ValueString())+"/roles", q, nil)
	if err != nil {
		diags.AddError("Unable to assign roles to user "+m.UserID.ValueString(), err.Error())
		return
	}
	recordResultCode(&m.actionResultCode, out)
}

func (r *roleUserResource) remove(ctx context.Context, m *roleUserModel, roles []string, diags *diag.Diagnostics) {
	out, err := doWazuh[any](ctx, r.client, http.MethodDelete, "/security/users/"+pathEscape(m.UserID.ValueString())+"/roles", values("role_ids", joinIDs(roles)), nil)
	if err == nil {
		if ferr := out.failure(); ferr != nil && !isAPINotFound(ferr) {
			err = ferr
		}
	}
	if err != nil && !isAPINotFound(err) {
		diags.AddError("Unable to remove roles from user "+m.UserID.ValueString(), err.Error())
		return
	}
	if out != nil {
		recordResultCode(&m.actionResultCode, out)
	}
}

func (r *roleUserResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan roleUserModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	roles := stringList(ctx, plan.RoleIDs, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	r.assign(ctx, &plan, roles, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	plan.ID = types.StringValue(plan.UserID.ValueString() + "|" + joinIDs(roles))
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *roleUserResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state roleUserModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	user := state.UserID.ValueString()
	item, err := readSecurityItem(ctx, r.client, "users", "user_ids", user)
	if err != nil {
		resp.Diagnostics.AddError("Unable to read user "+user, err.Error())
		return
	}
	if item == nil {
		resp.State.RemoveResource(ctx)
		return
	}
	wanted := stringList(ctx, state.RoleIDs, &resp.Diagnostics)
	present := keepPresent(wanted, item.Roles)
	if len(present) == 0 {
		resp.State.RemoveResource(ctx)
		return
	}
	if len(present) != len(wanted) {
		state.RoleIDs = stringListValue(present)
	}
	setResultIfNull(&state.actionResultCode)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *roleUserResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state roleUserModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	newRoles := stringList(ctx, plan.RoleIDs, &resp.Diagnostics)
	oldRoles := stringList(ctx, state.RoleIDs, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	toAdd, toRemove := diffIDs(oldRoles, newRoles)
	plan.actionResultCode = state.actionResultCode
	if len(toAdd) > 0 {
		r.assign(ctx, &plan, toAdd, &resp.Diagnostics)
	}
	if len(toRemove) > 0 && !resp.Diagnostics.HasError() {
		r.remove(ctx, &plan, toRemove, &resp.Diagnostics)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	plan.ID = types.StringValue(plan.UserID.ValueString() + "|" + joinIDs(newRoles))
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// diffIDs returns what to add and what to remove to go from old to new.
func diffIDs(oldIDs, newIDs []string) (add, remove []string) {
	inOld, inNew := map[string]bool{}, map[string]bool{}
	for _, v := range oldIDs {
		inOld[v] = true
	}
	for _, v := range newIDs {
		inNew[v] = true
		if !inOld[v] {
			add = append(add, v)
		}
	}
	for _, v := range oldIDs {
		if !inNew[v] {
			remove = append(remove, v)
		}
	}
	return add, remove
}

func (r *roleUserResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state roleUserModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	roles := stringList(ctx, state.RoleIDs, &resp.Diagnostics)
	if resp.Diagnostics.HasError() || len(roles) == 0 {
		return
	}
	r.remove(ctx, &state, roles, &resp.Diagnostics)
}

func (r *roleUserResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	user, roles, ok := strings.Cut(req.ID, ":")
	if !ok {
		user, roles, ok = strings.Cut(req.ID, "|")
	}
	ids := parseIDList(roles)
	if !ok || strings.TrimSpace(user) == "" || len(ids) == 0 {
		resp.Diagnostics.AddError("Invalid import ID", fmt.Sprintf("expected \"<user_id>:<role_id>,<role_id>\", got %q", req.ID))
		return
	}
	user = strings.TrimSpace(user)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), user+"|"+joinIDs(ids))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("user_id"), user)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("role_ids"), ids)...)
}

// --- wazuh_policy_role and wazuh_security_rule_role --------------------------

// roleLinkResource links numeric IDs (policies or security rules) to a role.
type roleLinkResource struct {
	typeName string // "policy_role" or "security_rule_role"
	listAttr string // "policy_ids" or "rule_ids"
	param    string // query parameter of the IDs
	endpoint string // "policies" or "rules"
	what     string // "policies" or "security rules"
	position bool
	client   *APIClient
}

var (
	_ resource.ResourceWithConfigure   = (*roleLinkResource)(nil)
	_ resource.ResourceWithImportState = (*roleLinkResource)(nil)
)

func newPolicyRoleResource() resource.Resource {
	return &roleLinkResource{typeName: "policy_role", listAttr: "policy_ids", param: "policy_ids", endpoint: "policies", what: "policies", position: true}
}

func newSecurityRuleRoleResource() resource.Resource {
	return &roleLinkResource{typeName: "security_rule_role", listAttr: "rule_ids", param: "rule_ids", endpoint: "rules", what: "security rules"}
}

type roleLinkModel struct {
	ID       types.String
	RoleID   types.String
	IDs      types.List
	Position types.Int64
	actionResultCode
}

func (r *roleLinkResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + r.typeName
}

func (r *roleLinkResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	ids := int64ListAttribute(fmt.Sprintf("IDs of the %s to link to the role. Changing the list replaces the resource.", r.what), true, true)
	ids.Validators = []validator.List{listvalidator.SizeAtLeast(1)}
	attrs := map[string]schema.Attribute{
		"id":       idAttribute("Role and linked IDs."),
		"role_id":  requiredString("ID of the role.", true),
		r.listAttr: ids,
	}
	if r.position {
		attrs["position"] = positionAttribute("Position the policies are inserted at in the role's policy list (order of evaluation). Omit to append them.", true)
	}
	resp.Schema = schema.Schema{
		Description: fmt.Sprintf("Links %[1]s to an RBAC role (POST/DELETE /security/roles/{role_id}/%[2]s). Other %[1]s of the role are "+
			"left alone. Import with \"<role_id>:<id>,<id>\".", r.what, r.endpoint),
		Attributes: mergeAttributes(attrs, resultAttributesCode()),
	}
}

func (r *roleLinkResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (r *roleLinkResource) get(ctx context.Context, src interface {
	GetAttribute(context.Context, path.Path, any) diag.Diagnostics
}, diags *diag.Diagnostics,
) *roleLinkModel {
	m := &roleLinkModel{}
	diags.Append(src.GetAttribute(ctx, path.Root("id"), &m.ID)...)
	diags.Append(src.GetAttribute(ctx, path.Root("role_id"), &m.RoleID)...)
	diags.Append(src.GetAttribute(ctx, path.Root(r.listAttr), &m.IDs)...)
	if r.position {
		diags.Append(src.GetAttribute(ctx, path.Root("position"), &m.Position)...)
	}
	for name, dst := range map[string]any{
		"message": &m.Message, "total_affected": &m.TotalAffected, "total_failed": &m.TotalFailed,
		"error_code": &m.ErrorCode, "timestamp": &m.Timestamp,
	} {
		diags.Append(src.GetAttribute(ctx, path.Root(name), dst)...)
	}
	return m
}

func (r *roleLinkResource) set(ctx context.Context, dst interface {
	SetAttribute(context.Context, path.Path, any) diag.Diagnostics
}, m *roleLinkModel, diags *diag.Diagnostics,
) {
	diags.Append(dst.SetAttribute(ctx, path.Root("id"), m.ID)...)
	diags.Append(dst.SetAttribute(ctx, path.Root("role_id"), m.RoleID)...)
	diags.Append(dst.SetAttribute(ctx, path.Root(r.listAttr), m.IDs)...)
	if r.position {
		diags.Append(dst.SetAttribute(ctx, path.Root("position"), m.Position)...)
	}
	for name, v := range map[string]any{
		"message": m.Message, "total_affected": m.TotalAffected, "total_failed": m.TotalFailed,
		"error_code": m.ErrorCode, "timestamp": m.Timestamp,
	} {
		diags.Append(dst.SetAttribute(ctx, path.Root(name), v)...)
	}
}

// formatID is the ID v1.0.0 gave the relation.
func (r *roleLinkResource) formatID(role string, ids []string) string {
	if r.position {
		return fmt.Sprintf("role-%s-policies-%s", role, joinIDs(ids))
	}
	return role + ":" + joinIDs(ids)
}

func (r *roleLinkResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	plan := r.get(ctx, req.Plan, &resp.Diagnostics)
	ids := int64Strings(int64List(ctx, plan.IDs, &resp.Diagnostics))
	if resp.Diagnostics.HasError() {
		return
	}
	role := plan.RoleID.ValueString()
	q := values(r.param, joinIDs(ids))
	if r.position && !plan.Position.IsNull() && !plan.Position.IsUnknown() {
		q.Set("position", strconv.FormatInt(plan.Position.ValueInt64(), 10))
	}
	out, err := doWazuhStrict[any](ctx, r.client, http.MethodPost, "/security/roles/"+pathEscape(role)+"/"+r.endpoint, q, nil)
	if err != nil {
		resp.Diagnostics.AddError(fmt.Sprintf("Unable to link %s to role %s", r.what, role), err.Error())
		return
	}
	recordResultCode(&plan.actionResultCode, out)
	plan.ID = types.StringValue(r.formatID(role, ids))
	r.set(ctx, &resp.State, plan, &resp.Diagnostics)
}

func (r *roleLinkResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	state := r.get(ctx, req.State, &resp.Diagnostics)
	wanted := int64Strings(int64List(ctx, state.IDs, &resp.Diagnostics))
	if resp.Diagnostics.HasError() {
		return
	}
	role := state.RoleID.ValueString()
	item, err := readSecurityItem(ctx, r.client, "roles", "role_ids", role)
	if err != nil {
		resp.Diagnostics.AddError("Unable to read role "+role, err.Error())
		return
	}
	if item == nil {
		resp.State.RemoveResource(ctx)
		return
	}
	have := item.Policies
	if !r.position {
		have = item.Rules
	}
	present := keepPresent(wanted, have)
	if len(present) == 0 {
		resp.State.RemoveResource(ctx)
		return
	}
	if len(present) != len(wanted) {
		nums, _ := parseInt64List(joinIDs(present))
		state.IDs = int64ListValue(nums)
	}
	setResultIfNull(&state.actionResultCode)
	r.set(ctx, &resp.State, state, &resp.Diagnostics)
}

func (r *roleLinkResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	noUpdate(ctx, req, resp)
}

func (r *roleLinkResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	state := r.get(ctx, req.State, &resp.Diagnostics)
	ids := int64Strings(int64List(ctx, state.IDs, &resp.Diagnostics))
	if resp.Diagnostics.HasError() || len(ids) == 0 {
		return
	}
	role := state.RoleID.ValueString()
	out, err := doWazuh[any](ctx, r.client, http.MethodDelete, "/security/roles/"+pathEscape(role)+"/"+r.endpoint, values(r.param, joinIDs(ids)), nil)
	if err == nil {
		err = out.failure()
	}
	if err != nil && !isAPINotFound(err) {
		resp.Diagnostics.AddError(fmt.Sprintf("Unable to unlink %s from role %s", r.what, role), err.Error())
	}
}

func (r *roleLinkResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	role, list, ok := strings.Cut(req.ID, ":")
	ids, err := parseInt64List(list)
	if !ok || strings.TrimSpace(role) == "" || err != nil || len(ids) == 0 {
		resp.Diagnostics.AddError("Invalid import ID", fmt.Sprintf("expected \"<role_id>:<id>,<id>\" with numeric IDs, got %q", req.ID))
		return
	}
	role = strings.TrimSpace(role)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), r.formatID(role, int64Strings(ids)))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("role_id"), role)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(r.listAttr), ids)...)
}

// --- wazuh_agent_group -------------------------------------------------------

var (
	_ resource.ResourceWithConfigure   = (*agentGroupResource)(nil)
	_ resource.ResourceWithImportState = (*agentGroupResource)(nil)
)

func newAgentGroupResource() resource.Resource { return &agentGroupResource{} }

type agentGroupResource struct{ client *APIClient }

type agentGroupModel struct {
	ID               types.String `tfsdk:"id"`
	AgentID          types.String `tfsdk:"agent_id"`
	AgentsList       types.List   `tfsdk:"agents_list"`
	GroupID          types.String `tfsdk:"group_id"`
	ForceSingleGroup types.Bool   `tfsdk:"force_single_group"`
	actionResultCode
}

func (r *agentGroupResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent_group"
}

func (r *agentGroupResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Assigns agents to a group: one agent with agent_id (PUT /agents/{agent_id}/group/{group_id}) or several with " +
			"agents_list (PUT /agents/group). Destroying the resource removes the agents from the group. Import a single agent " +
			"with \"<agent_id>:<group_id>\".",
		Attributes: mergeAttributes(map[string]schema.Attribute{
			"id":                 idAttribute("Agent and group (<agent_id>-<group_id>), or group and time for agents_list."),
			"agent_id":           optionalString("ID of the agent to assign. Takes precedence over agents_list.", true),
			"agents_list":        stringListAttribute("IDs of the agents to assign, when agent_id is not set.", false, true),
			"group_id":           requiredString("Name of the group.", true),
			"force_single_group": optionalBool("Remove the agents from every other group they belong to.", false, true),
		}, resultAttributesCode()),
	}
}

func (r *agentGroupResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (r *agentGroupResource) agents(ctx context.Context, m *agentGroupModel, diags *diag.Diagnostics) []string {
	if a := strings.TrimSpace(m.AgentID.ValueString()); a != "" {
		return []string{a}
	}
	return stringList(ctx, m.AgentsList, diags)
}

func (r *agentGroupResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan agentGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	group := plan.GroupID.ValueString()
	agent := strings.TrimSpace(plan.AgentID.ValueString())
	var (
		out *wazuhResponse[any]
		err error
	)
	if agent != "" {
		q := values()
		if plan.ForceSingleGroup.ValueBool() {
			q.Set("force_single_group", "true")
		}
		out, err = doWazuhStrict[any](ctx, r.client, http.MethodPut, "/agents/"+pathEscape(agent)+"/group/"+pathEscape(group), q, nil)
	} else {
		agents := stringList(ctx, plan.AgentsList, &resp.Diagnostics)
		if len(agents) == 0 {
			resp.Diagnostics.AddError("Missing agents", "Set agent_id or a non-empty agents_list.")
			return
		}
		q := values("group_id", group, "agents_list", joinIDs(agents))
		if plan.ForceSingleGroup.ValueBool() {
			q.Set("force_single_group", "true")
		}
		out, err = doWazuh[any](ctx, r.client, http.MethodPut, "/agents/group", q, nil)
		if err == nil {
			actionFailure(out, "Assigning agents to group "+group, &resp.Diagnostics)
		}
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to assign agents to group "+group, err.Error())
		return
	}
	if resp.Diagnostics.HasError() {
		return
	}
	recordResultCode(&plan.actionResultCode, out)
	if agent != "" {
		plan.ID = types.StringValue(agent + "-" + group)
	} else {
		plan.ID = types.StringValue(group + "-" + nowCompact())
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *agentGroupResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state agentGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	agents := r.agents(ctx, &state, &resp.Diagnostics)
	if resp.Diagnostics.HasError() || len(agents) == 0 {
		return
	}
	group := state.GroupID.ValueString()
	out, err := doWazuh[wazuhAgent](ctx, r.client, http.MethodGet, "/agents", values("agents_list", joinIDs(agents), "select", "id,group"), nil)
	if err != nil && !isAPINotFound(err) {
		resp.Diagnostics.AddError("Unable to read the groups of the agents", err.Error())
		return
	}
	inGroup := map[string]bool{}
	if out != nil {
		for _, a := range out.Data.AffectedItems {
			for _, g := range a.Group {
				if g == group {
					inGroup[a.ID] = true
				}
			}
		}
	}
	var present []string
	for _, a := range agents {
		if inGroup[a] {
			present = append(present, a)
		}
	}
	if len(present) == 0 {
		resp.State.RemoveResource(ctx)
		return
	}
	if len(present) != len(agents) && strings.TrimSpace(state.AgentID.ValueString()) == "" {
		state.AgentsList = stringListValue(present)
	}
	setResultIfNull(&state.actionResultCode)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *agentGroupResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	noUpdate(ctx, req, resp)
}

func (r *agentGroupResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state agentGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	group := state.GroupID.ValueString()
	var (
		out *wazuhResponse[any]
		err error
	)
	if agent := strings.TrimSpace(state.AgentID.ValueString()); agent != "" {
		out, err = doWazuh[any](ctx, r.client, http.MethodDelete, "/agents/"+pathEscape(agent)+"/group/"+pathEscape(group), nil, nil)
	} else {
		agents := stringList(ctx, state.AgentsList, &resp.Diagnostics)
		if len(agents) == 0 {
			return
		}
		out, err = doWazuh[any](ctx, r.client, http.MethodDelete, "/agents/group", values("group_id", group, "agents_list", joinIDs(agents)), nil)
	}
	if err == nil {
		err = out.failure()
	}
	if err != nil && !isAPINotFound(err) {
		resp.Diagnostics.AddError("Unable to remove agents from group "+group, err.Error())
	}
}

func (r *agentGroupResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	agent, group, ok := strings.Cut(req.ID, ":")
	if !ok {
		// v1.0.0 IDs: <agent_id>-<group_id>; agent IDs are digits only.
		agent, group, ok = strings.Cut(req.ID, "-")
	}
	if !ok || agent == "" || group == "" {
		resp.Diagnostics.AddError("Invalid import ID", fmt.Sprintf("expected \"<agent_id>:<group_id>\", got %q", req.ID))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), agent+"-"+group)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("agent_id"), agent)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("group_id"), group)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("force_single_group"), false)...)
}
