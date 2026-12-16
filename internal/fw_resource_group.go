package internal

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// --- wazuh_group -------------------------------------------------------------

var groupNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)

var (
	_ resource.ResourceWithConfigure   = (*groupResource)(nil)
	_ resource.ResourceWithImportState = (*groupResource)(nil)
)

func newGroupResource() resource.Resource { return &groupResource{} }

type groupResource struct{ client *APIClient }

type groupModel struct {
	ID      types.String `tfsdk:"id"`
	GroupID types.String `tfsdk:"group_id"`
}

func (r *groupResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_group"
}

func (r *groupResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	groupID := requiredString("Name of the group: letters, digits, '_', '-' and '.', not '.' or '..'. Changing it replaces the group.", true)
	groupID.Validators = []validator.String{
		stringvalidator.RegexMatches(groupNamePattern, "may contain letters, digits, '_', '-' and '.'"),
		stringvalidator.NoneOf(".", ".."),
		stringvalidator.LengthAtMost(128),
	}
	resp.Schema = schema.Schema{
		Description: "Manages an agent group (POST/GET/DELETE /groups).",
		Attributes: map[string]schema.Attribute{
			"id":       idAttribute("Name of the group."),
			"group_id": groupID,
		},
	}
}

func (r *groupResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (r *groupResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan groupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := plan.GroupID.ValueString()
	if err := doJSON(ctx, r.client, http.MethodPost, "/groups", nil, map[string]string{"group_id": name}, nil); err != nil {
		resp.Diagnostics.AddError("Unable to create group "+name, err.Error())
		return
	}
	plan.ID = types.StringValue(name)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *groupResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state groupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := state.ID.ValueString()
	exists, err := groupExists(ctx, r.client, name)
	if err != nil {
		resp.Diagnostics.AddError("Unable to read group "+name, err.Error())
		return
	}
	if !exists {
		resp.State.RemoveResource(ctx)
		return
	}
	state.GroupID = types.StringValue(name)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func groupExists(ctx context.Context, c *APIClient, name string) (bool, error) {
	out, err := doWazuh[json.RawMessage](ctx, c, http.MethodGet, "/groups", values("groups_list", name), nil)
	if err != nil {
		if isAPINotFound(err) {
			return false, nil
		}
		return false, err
	}
	return len(out.Data.AffectedItems) > 0, nil
}

func (r *groupResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	noUpdate(ctx, req, resp)
}

func (r *groupResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state groupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := state.ID.ValueString()
	out, err := doWazuh[any](ctx, r.client, http.MethodDelete, "/groups", values("groups_list", name), nil)
	if err == nil {
		err = out.failure()
	}
	if err != nil && !isAPINotFound(err) {
		resp.Diagnostics.AddError("Unable to delete group "+name, err.Error())
	}
}

func (r *groupResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("group_id"), req.ID)...)
}

// --- wazuh_group_configuration -----------------------------------------------

var (
	_ resource.ResourceWithConfigure   = (*groupConfigurationResource)(nil)
	_ resource.ResourceWithImportState = (*groupConfigurationResource)(nil)
)

func newGroupConfigurationResource() resource.Resource { return &groupConfigurationResource{} }

type groupConfigurationResource struct{ client *APIClient }

type groupConfigurationModel struct {
	ID               types.String `tfsdk:"id"`
	GroupID          types.String `tfsdk:"group_id"`
	ConfigurationXML types.String `tfsdk:"configuration_xml"`
}

func (r *groupConfigurationResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_group_configuration"
}

func (r *groupConfigurationResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	xml := requiredString("Content of the group's agent.conf (the <agent_config> blocks). Wazuh re-indents the file it stores; "+
		"a difference in indentation or blank lines only is not a change.", false)
	xml.PlanModifiers = append(xml.PlanModifiers, textSemanticEqual())
	resp.Schema = schema.Schema{
		Description: "Manages the shared configuration (agent.conf) of an agent group (PUT /groups/{group_id}/configuration). " +
			"Destroying the resource leaves the configuration in place.",
		Attributes: map[string]schema.Attribute{
			"id":                idAttribute("Name of the group."),
			"group_id":          requiredString("Name of the group.", true),
			"configuration_xml": xml,
		},
	}
}

func (r *groupConfigurationResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (r *groupConfigurationResource) put(ctx context.Context, m *groupConfigurationModel) error {
	_, err := doRaw(ctx, r.client, http.MethodPut, "/groups/"+pathEscape(m.GroupID.ValueString())+"/configuration",
		nil, "application/xml", []byte(m.ConfigurationXML.ValueString()))
	return err
}

func (r *groupConfigurationResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan groupConfigurationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.put(ctx, &plan); err != nil {
		resp.Diagnostics.AddError("Unable to set the configuration of group "+plan.GroupID.ValueString(), err.Error())
		return
	}
	plan.ID = plan.GroupID
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *groupConfigurationResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state groupConfigurationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	group := state.ID.ValueString()
	// The agent.conf file as stored, not the parsed JSON form of
	// GET /groups/{group_id}/configuration.
	body, err := doRequest(ctx, r.client, http.MethodGet, "/groups/"+pathEscape(group)+"/files/agent.conf", values("raw", "true"), "", nil)
	if err == nil {
		err = envelopeError(body)
	}
	if isAPINotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to read the configuration of group "+group, err.Error())
		return
	}
	state.GroupID = types.StringValue(group)
	state.ConfigurationXML = keepStateText(state.ConfigurationXML, string(body))
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *groupConfigurationResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan groupConfigurationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.put(ctx, &plan); err != nil {
		resp.Diagnostics.AddError("Unable to set the configuration of group "+plan.GroupID.ValueString(), err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *groupConfigurationResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
}

func (r *groupConfigurationResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("group_id"), req.ID)...)
}
