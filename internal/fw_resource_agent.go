package internal

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.ResourceWithConfigure   = (*agentResource)(nil)
	_ resource.ResourceWithImportState = (*agentResource)(nil)
)

func newAgentResource() resource.Resource { return &agentResource{} }

type agentResource struct{ client *APIClient }

type agentModel struct {
	ID                           types.String `tfsdk:"id"`
	Name                         types.String `tfsdk:"name"`
	AgentID                      types.String `tfsdk:"agent_id"`
	IP                           types.String `tfsdk:"ip"`
	Key                          types.String `tfsdk:"key"`
	KeyWO                        types.String `tfsdk:"key_wo"`
	KeyWOVersion                 types.Int64  `tfsdk:"key_wo_version"`
	PurgeOnDestroy               types.Bool   `tfsdk:"purge_on_destroy"`
	Status                       types.String `tfsdk:"status"`
	RegisterIP                   types.String `tfsdk:"register_ip"`
	Manager                      types.String `tfsdk:"manager"`
	Version                      types.String `tfsdk:"version"`
	NodeName                     types.String `tfsdk:"node_name"`
	ForceEnabled                 types.Bool   `tfsdk:"force_enabled"`
	ForceDisconnectedTimeEnabled types.Bool   `tfsdk:"force_disconnected_time_enabled"`
	ForceDisconnectedTimeValue   types.String `tfsdk:"force_disconnected_time_value"`
	ForceAfterRegistrationTime   types.String `tfsdk:"force_after_registration_time"`
}

// wazuhAgent is an item of GET /agents. 5.0 dropped manager and node_name.
type wazuhAgent struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	IP            string   `json:"ip"`
	RegisterIP    string   `json:"registerIP"`
	Status        string   `json:"status"`
	Manager       string   `json:"manager"`
	Version       string   `json:"version"`
	NodeName      string   `json:"node_name"`
	Group         []string `json:"group"`
	DateAdd       string   `json:"dateAdd"`
	LastKeepAlive string   `json:"lastKeepAlive"`
	OS            struct {
		Name     string `json:"name"`
		Platform string `json:"platform"`
		Version  string `json:"version"`
		Arch     string `json:"arch"`
	} `json:"os"`
}

func (r *agentResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent"
}

func (r *agentResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replaceKeep := []planmodifier.String{stringplanmodifier.UseStateForUnknown(), stringplanmodifier.RequiresReplace()}
	name := requiredString("Name of the agent. Changing it replaces the agent.", true)
	name.Validators = []validator.String{stringvalidator.LengthBetween(1, 128)}
	resp.Schema = schema.Schema{
		Description: "Registers an agent on the manager (POST /agents/insert) and removes it on destroy (DELETE /agents). " +
			"Every argument replaces the agent when changed.",
		Attributes: map[string]schema.Attribute{
			"id":   idAttribute("Agent ID."),
			"name": name,
			"agent_id": schema.StringAttribute{
				Optional: true, Computed: true, PlanModifiers: replaceKeep,
				Description: "Agent ID (e.g. \"010\"). Omit to let the manager assign the next free ID.",
			},
			"ip": schema.StringAttribute{
				Optional: true, Computed: true, PlanModifiers: replaceKeep,
				Description: "IP address, network (IP/NET) or \"any\" the agent may connect from. Omit to let the manager decide.",
			},
			"key": schema.StringAttribute{
				Optional: true, Computed: true, Sensitive: true, PlanModifiers: replaceKeep,
				Description: "Key the agent authenticates with (64 hexadecimal characters on Wazuh 5.0). Omit to let the manager generate one. " +
					"On import it is read with GET /agents/{agent_id}/key, which Wazuh 5.0 allows administrators only (agent:read_secrets).",
			},
			"key_wo": schema.StringAttribute{
				Optional: true, WriteOnly: true,
				Description: "Key of the agent, kept out of the plan and the state (Terraform 1.11+): the key attribute then stays empty. " +
					"Changing key_wo_version replaces the agent with the key_wo of the configuration.",
				Validators: []validator.String{stringvalidator.ConflictsWith(path.MatchRoot("key"))},
			},
			"key_wo_version": schema.Int64Attribute{
				Optional:      true,
				Description:   "Version of key_wo: changing it replaces the agent with the new key.",
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"purge_on_destroy": optionalBool("Remove the agent from the key store too (purge) when it is destroyed.", false, true),
			"status":           computedString("Connection status of the agent (active, pending, never_connected, disconnected)."),
			"register_ip":      computedString("IP the agent was registered with."),
			"manager":          computedString("Manager the agent reports to (Wazuh 4.x)."),
			"version":          computedString("Wazuh version of the agent."),
			"node_name":        computedString("Cluster node the agent is connected to (Wazuh 4.x)."),
			"force_enabled": optionalBool("Replace an existing agent with the same name or IP (Wazuh 4.x: also the same ID) "+
				"when the force conditions below are met. On Wazuh 5.0 the API user also needs agent:delete over every agent.", false, true),
			"force_disconnected_time_enabled": optionalBool("Only replace an agent that has been disconnected for force_disconnected_time_value.", true, true),
			"force_disconnected_time_value":   optionalStringDefault("Time the agent to replace must have been disconnected (e.g. \"30m\", \"2h\", \"7d\").", "1h", true),
			"force_after_registration_time":   optionalStringDefault("Time the agent to replace must have been registered (e.g. \"1h\", \"7d\").", "1h", true),
		},
	}
}

func (r *agentResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (r *agentResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan agentModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := strings.TrimSpace(plan.Name.ValueString())
	body := map[string]any{"name": name}
	for k, v := range map[string]types.String{"id": plan.AgentID, "ip": plan.IP, "key": plan.Key} {
		if s := strings.TrimSpace(v.ValueString()); s != "" {
			body[k] = s
		}
	}
	keyWO := writeOnlyConfigString(ctx, req.Config, path.Root("key_wo"), &resp.Diagnostics)
	if keyWO != "" {
		body["key"] = keyWO
	}
	if plan.ForceEnabled.ValueBool() {
		body["force"] = map[string]any{
			"enabled": true,
			"disconnected_time": map[string]any{
				"enabled": plan.ForceDisconnectedTimeEnabled.ValueBool(),
				"value":   plan.ForceDisconnectedTimeValue.ValueString(),
			},
			"after_registration_time": plan.ForceAfterRegistrationTime.ValueString(),
		}
	}
	var out struct {
		Data struct {
			ID  string `json:"id"`
			Key string `json:"key"`
		} `json:"data"`
	}
	if err := doJSON(ctx, r.client, http.MethodPost, "/agents/insert", nil, body, &out); err != nil {
		resp.Diagnostics.AddError("Unable to register agent "+name, err.Error())
		return
	}
	id := out.Data.ID
	if id == "" {
		id = plan.AgentID.ValueString()
	}
	if id == "" {
		resp.Diagnostics.AddError("Unable to register agent "+name, "Wazuh returned no agent ID.")
		return
	}
	plan.ID = types.StringValue(id)
	plan.AgentID = types.StringValue(id)
	switch {
	case keyWO != "":
		plan.Key = types.StringNull()
	case out.Data.Key != "":
		plan.Key = types.StringValue(out.Data.Key)
	}
	// A cluster lists a new agent a moment after registering it.
	var (
		agent *wazuhAgent
		err   error
	)
	for attempt := 0; attempt < 10; attempt++ {
		agent, err = readAgent(ctx, r.client, id)
		if err != nil || agent != nil {
			break
		}
		if err = sleepCtx(ctx, agentReadDelay); err != nil {
			break
		}
	}
	if err != nil || agent == nil {
		resp.Diagnostics.AddError("Unable to read the registered agent "+id, errText(err, "the agent is missing"))
		return
	}
	setAgentState(&plan, agent)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// agentReadDelay is the wait between reads of a new agent; a variable so
// tests can shorten it.
var agentReadDelay = time.Second

func errText(err error, fallback string) string {
	if err != nil {
		return err.Error()
	}
	return fallback
}

// readAgent returns nil when the agent does not exist.
func readAgent(ctx context.Context, c *APIClient, id string) (*wazuhAgent, error) {
	out, err := doWazuh[wazuhAgent](ctx, c, http.MethodGet, "/agents", values("agents_list", id), nil)
	if isAPINotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for i := range out.Data.AffectedItems {
		if out.Data.AffectedItems[i].ID == id {
			return &out.Data.AffectedItems[i], nil
		}
	}
	return nil, nil
}

func setAgentState(m *agentModel, a *wazuhAgent) {
	m.AgentID = types.StringValue(a.ID)
	m.Name = types.StringValue(a.Name)
	m.Status = types.StringValue(a.Status)
	m.RegisterIP = types.StringValue(a.RegisterIP)
	m.Manager = types.StringValue(a.Manager)
	m.Version = types.StringValue(a.Version)
	m.NodeName = types.StringValue(a.NodeName)
	// ip is what the agent was registered with; the connection IP changes.
	if m.IP.IsNull() || m.IP.IsUnknown() || m.IP.ValueString() == "" {
		m.IP = types.StringValue(a.RegisterIP)
	}
}

func (r *agentResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state agentModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()
	agent, err := readAgent(ctx, r.client, id)
	if err != nil {
		resp.Diagnostics.AddError("Unable to read agent "+id, err.Error())
		return
	}
	if agent == nil {
		resp.State.RemoveResource(ctx)
		return
	}
	setAgentState(&state, agent)
	if (state.Key.IsNull() || state.Key.ValueString() == "") && state.KeyWOVersion.IsNull() {
		state.Key = r.readKey(ctx, id, &resp.Diagnostics)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// readKey reads the agent key (after an import). A refusal is a warning: on
// Wazuh 5.0 only administrators may read keys.
func (r *agentResource) readKey(ctx context.Context, id string, diags *diag.Diagnostics) types.String {
	key, err := readAgentKey(ctx, r.client, id)
	if err != nil {
		diags.AddWarning("Unable to read the key of agent "+id, err.Error())
		return types.StringValue("")
	}
	return types.StringValue(key)
}

func readAgentKey(ctx context.Context, c *APIClient, id string) (string, error) {
	out, err := doWazuhStrict[struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}](ctx, c, http.MethodGet, "/agents/"+pathEscape(id)+"/key", nil, nil)
	if err != nil {
		return "", err
	}
	if len(out.Data.AffectedItems) == 0 {
		return "", nil
	}
	return out.Data.AffectedItems[0].Key, nil
}

func (r *agentResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	noUpdate(ctx, req, resp)
}

func (r *agentResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state agentModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()
	q := values("agents_list", id, "status", "all", "older_than", "0s")
	q.Set("purge", boolQuery(state.PurgeOnDestroy.ValueBool()))
	out, err := doWazuh[any](ctx, r.client, http.MethodDelete, "/agents", q, nil)
	if err == nil {
		err = out.failure()
	}
	if err != nil && !isAPINotFound(err) {
		resp.Diagnostics.AddError("Unable to delete agent "+id, err.Error())
	}
}

func (r *agentResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("agent_id"), req.ID)...)
	defaults := map[string]any{
		"purge_on_destroy": false, "force_enabled": false, "force_disconnected_time_enabled": true,
		"force_disconnected_time_value": "1h", "force_after_registration_time": "1h",
	}
	for attr, v := range defaults {
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(attr), v)...)
	}
}
