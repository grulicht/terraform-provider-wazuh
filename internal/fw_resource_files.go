package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// The ruleset file resources (wazuh_rule, wazuh_decoder, wazuh_cdb_list) and
// the configuration file resources (wazuh_manager_configuration,
// wazuh_node_configuration).

// --- ruleset files -----------------------------------------------------------

type rulesetFileResource struct {
	name        string // type name without the prefix
	endpoint    string // "rules", "decoders" or "lists"
	what        string // "rules file", ...
	relativeDir bool   // whether the type has relative_dirname
	client      *APIClient
}

var (
	_ resource.ResourceWithConfigure   = (*rulesetFileResource)(nil)
	_ resource.ResourceWithImportState = (*rulesetFileResource)(nil)
)

func newRuleResource() resource.Resource {
	return &rulesetFileResource{name: "rule", endpoint: "rules", what: "rules file", relativeDir: true}
}

func newDecoderResource() resource.Resource {
	return &rulesetFileResource{name: "decoder", endpoint: "decoders", what: "decoders file", relativeDir: true}
}

func newCDBListResource() resource.Resource {
	return &rulesetFileResource{name: "cdb_list", endpoint: "lists", what: "CDB list"}
}

// rulesetFileModel holds every attribute; RelativeDirname is ignored by the
// types without it (rulesetFileModelNoDir is what they read and write).
type rulesetFileModel struct {
	ID              types.String `tfsdk:"id"`
	Filename        types.String `tfsdk:"filename"`
	Content         types.String `tfsdk:"content"`
	RelativeDirname types.String `tfsdk:"relative_dirname"`
	Overwrite       types.Bool   `tfsdk:"overwrite"`
}

type rulesetFileModelNoDir struct {
	ID        types.String `tfsdk:"id"`
	Filename  types.String `tfsdk:"filename"`
	Content   types.String `tfsdk:"content"`
	Overwrite types.Bool   `tfsdk:"overwrite"`
}

func (r *rulesetFileResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + r.name
}

func (r *rulesetFileResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	content := requiredString(fmt.Sprintf("Content of the %s.", r.what), false)
	content.PlanModifiers = []planmodifier.String{textSemanticEqual()}
	attrs := map[string]schema.Attribute{
		"id":        idAttribute("File name."),
		"filename":  requiredString(fmt.Sprintf("Name of the %s (e.g. local_%s.xml, or the list name for a CDB list), without a directory.", r.what, r.endpoint), true),
		"content":   content,
		"overwrite": optionalBool("Replace a file of the same name that already exists when the resource is created. Updates always replace the file.", true, false),
	}
	if r.relativeDir {
		attrs["relative_dirname"] = optionalString(fmt.Sprintf("Directory of the file, relative to the Wazuh installation (e.g. etc/%s). Empty uses the default directory of user files.", r.endpoint), true)
	}
	resp.Schema = schema.Schema{
		Description: fmt.Sprintf("Manages a %s of the manager (PUT/GET/DELETE /%s/files/{filename}). Wazuh 4.x only: Wazuh 5.0 manages "+
			"the ruleset as content of the Wazuh indexer. Reload the ruleset afterwards (wazuh_manager_analysisd_reload or "+
			"wazuh_node_analysisd_reload) for the manager to use it.", r.what, r.endpoint),
		Attributes: attrs,
	}
}

func (r *rulesetFileResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (r *rulesetFileResource) get(ctx context.Context, getter interface {
	Get(context.Context, any) diag.Diagnostics
}, diags *diag.Diagnostics,
) *rulesetFileModel {
	if r.relativeDir {
		var m rulesetFileModel
		diags.Append(getter.Get(ctx, &m)...)
		return &m
	}
	var m rulesetFileModelNoDir
	diags.Append(getter.Get(ctx, &m)...)
	return &rulesetFileModel{ID: m.ID, Filename: m.Filename, Content: m.Content, Overwrite: m.Overwrite}
}

func (r *rulesetFileResource) set(ctx context.Context, setter interface {
	Set(context.Context, any) diag.Diagnostics
}, m *rulesetFileModel, diags *diag.Diagnostics,
) {
	if r.relativeDir {
		diags.Append(setter.Set(ctx, m)...)
		return
	}
	diags.Append(setter.Set(ctx, &rulesetFileModelNoDir{ID: m.ID, Filename: m.Filename, Content: m.Content, Overwrite: m.Overwrite})...)
}

func (r *rulesetFileResource) path(m *rulesetFileModel) string {
	return "/" + r.endpoint + "/files/" + pathEscape(m.Filename.ValueString())
}

func (r *rulesetFileResource) query(m *rulesetFileModel) url.Values {
	return values("relative_dirname", m.RelativeDirname.ValueString())
}

func (r *rulesetFileResource) upload(ctx context.Context, m *rulesetFileModel, overwrite bool) error {
	q := r.query(m)
	q.Set("overwrite", boolQuery(overwrite))
	_, err := doRaw(ctx, r.client, http.MethodPut, r.path(m), q, "application/octet-stream", []byte(m.Content.ValueString()))
	return err
}

func (r *rulesetFileResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	plan := r.get(ctx, req.Plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() || !requireWazuh4(ctx, r.client, "wazuh_"+r.name, hintRuleset, &resp.Diagnostics) {
		return
	}
	if err := r.upload(ctx, plan, plan.Overwrite.ValueBool()); err != nil {
		resp.Diagnostics.AddError("Unable to upload the "+r.what+" "+plan.Filename.ValueString(), err.Error())
		return
	}
	plan.ID = plan.Filename
	r.set(ctx, &resp.State, plan, &resp.Diagnostics)
}

func (r *rulesetFileResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	state := r.get(ctx, req.State, &resp.Diagnostics)
	if resp.Diagnostics.HasError() || !requireWazuh4(ctx, r.client, "wazuh_"+r.name, hintRuleset, &resp.Diagnostics) {
		return
	}
	if state.Filename.IsNull() || state.Filename.ValueString() == "" {
		state.Filename = state.ID
	}
	q := r.query(state)
	q.Set("raw", "true")
	body, err := doRequest(ctx, r.client, http.MethodGet, r.path(state), q, "", nil)
	if err == nil {
		err = envelopeError(body)
	}
	if isAPINotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Unable to read the "+r.what+" "+state.Filename.ValueString(), err.Error())
		return
	}
	state.Content = keepStateText(state.Content, string(body))
	if state.Overwrite.IsNull() {
		state.Overwrite = types.BoolValue(true)
	}
	if r.relativeDir && state.RelativeDirname.IsNull() {
		state.RelativeDirname = types.StringValue("")
	}
	r.set(ctx, &resp.State, state, &resp.Diagnostics)
}

func (r *rulesetFileResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	plan := r.get(ctx, req.Plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() || !requireWazuh4(ctx, r.client, "wazuh_"+r.name, hintRuleset, &resp.Diagnostics) {
		return
	}
	if err := r.upload(ctx, plan, true); err != nil {
		resp.Diagnostics.AddError("Unable to upload the "+r.what+" "+plan.Filename.ValueString(), err.Error())
		return
	}
	r.set(ctx, &resp.State, plan, &resp.Diagnostics)
}

func (r *rulesetFileResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	state := r.get(ctx, req.State, &resp.Diagnostics)
	if resp.Diagnostics.HasError() || !requireWazuh4(ctx, r.client, "wazuh_"+r.name, hintRuleset, &resp.Diagnostics) {
		return
	}
	body, err := doRequest(ctx, r.client, http.MethodDelete, r.path(state), r.query(state), "", nil)
	if err == nil {
		err = envelopeError(body)
	}
	if err != nil && !isAPINotFound(err) {
		resp.Diagnostics.AddError("Unable to delete the "+r.what+" "+state.Filename.ValueString(), err.Error())
	}
}

// ImportState takes the file name; a rules or decoders file outside the
// default directory is imported as <relative_dirname>:<filename>.
func (r *rulesetFileResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	filename, dir := req.ID, ""
	if r.relativeDir {
		if i := lastIndexByte(req.ID, ':'); i >= 0 {
			dir, filename = req.ID[:i], req.ID[i+1:]
		}
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("relative_dirname"), dir)...)
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), filename)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("filename"), filename)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("overwrite"), true)...)
}

func lastIndexByte(s string, b byte) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == b {
			return i
		}
	}
	return -1
}

// --- configuration files -----------------------------------------------------

// configFileResource manages a whole ossec.conf: the manager's
// (/manager/configuration, 4.x) or a cluster node's (/cluster/{node_id}/configuration).
type configFileResource struct {
	node   bool
	client *APIClient
}

var (
	_ resource.ResourceWithConfigure   = (*configFileResource)(nil)
	_ resource.ResourceWithImportState = (*configFileResource)(nil)
)

func newManagerConfigurationResource() resource.Resource { return &configFileResource{} }

func newNodeConfigurationResource() resource.Resource { return &configFileResource{node: true} }

type managerConfigurationModel struct {
	ID                   types.String `tfsdk:"id"`
	ConfigurationXML     types.String `tfsdk:"configuration_xml"`
	LastUpdatedTimestamp types.String `tfsdk:"last_updated_timestamp"`
	Message              types.String `tfsdk:"message"`
}

type nodeConfigurationModel struct {
	ID               types.String `tfsdk:"id"`
	NodeID           types.String `tfsdk:"node_id"`
	ConfigurationXML types.String `tfsdk:"configuration_xml"`
}

func (r *configFileResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	if r.node {
		resp.TypeName = req.ProviderTypeName + "_node_configuration"
	} else {
		resp.TypeName = req.ProviderTypeName + "_manager_configuration"
	}
}

func (r *configFileResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	xml := requiredString("Whole content of the configuration file (ossec.conf on 4.x, wazuh-manager.conf on 5.0). "+
		"A difference in indentation or blank lines only is not a change.", false)
	xml.PlanModifiers = []planmodifier.String{textSemanticEqual()}
	if r.node {
		resp.Schema = schema.Schema{
			Description: "Manages the configuration file of a cluster node (PUT/GET /cluster/{node_id}/configuration). Every Wazuh 5.0 server " +
				"is a cluster node; on 4.x the cluster must be enabled. Restart the node (wazuh_node_restart) to apply it. Destroying the " +
				"resource leaves the configuration in place. On Wazuh 5.0 the API masks credentials (*****) for users without " +
				"cluster:read_secrets; use an administrator for this resource.",
			Attributes: map[string]schema.Attribute{
				"id":                idAttribute("Name of the node."),
				"node_id":           requiredString("Name of the cluster node (e.g. \"node01\").", true),
				"configuration_xml": xml,
			},
		}
		return
	}
	resp.Schema = schema.Schema{
		Description: "Manages the configuration file of a standalone Wazuh manager (PUT/GET /manager/configuration). Wazuh 4.x only; " +
			"on Wazuh 5.0 use wazuh_node_configuration. Restart the manager (wazuh_manager_restart) to apply it. Destroying the resource " +
			"leaves the configuration in place.",
		Attributes: map[string]schema.Attribute{
			"id":                     idAttribute("Always \"manager\"."),
			"configuration_xml":      xml,
			"last_updated_timestamp": computedString("UTC time (RFC 3339) Terraform last uploaded the configuration."),
			"message":                computedString("Message Wazuh returned for the last upload."),
		},
	}
}

func (r *configFileResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (r *configFileResource) gate(ctx context.Context, diags *diag.Diagnostics) bool {
	if r.node {
		return true
	}
	return requireWazuh4(ctx, r.client, "wazuh_manager_configuration", hintManagerConfig, diags)
}

func (r *configFileResource) endpoint(node string) string {
	if r.node {
		return "/cluster/" + pathEscape(node) + "/configuration"
	}
	return "/manager/configuration"
}

// upload sends the file and returns the message of Wazuh's answer.
func (r *configFileResource) upload(ctx context.Context, node, xml string) (string, error) {
	body, err := doRaw(ctx, r.client, http.MethodPut, r.endpoint(node), nil, "application/octet-stream", []byte(xml))
	if err != nil {
		return "", err
	}
	var out wazuhResponse[any]
	_ = json.Unmarshal(body, &out)
	return out.Message, nil
}

func (r *configFileResource) download(ctx context.Context, node string) (string, error) {
	body, err := doRequest(ctx, r.client, http.MethodGet, r.endpoint(node), values("raw", "true"), "", nil)
	if err == nil {
		err = envelopeError(body)
	}
	return string(body), err
}

func (r *configFileResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.write(ctx, req.Plan.Get, &resp.State, &resp.Diagnostics)
}

func (r *configFileResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.write(ctx, req.Plan.Get, &resp.State, &resp.Diagnostics)
}

func (r *configFileResource) write(ctx context.Context, get func(context.Context, any) diag.Diagnostics, state interface {
	Set(context.Context, any) diag.Diagnostics
}, diags *diag.Diagnostics,
) {
	if !r.gate(ctx, diags) {
		return
	}
	if r.node {
		var plan nodeConfigurationModel
		diags.Append(get(ctx, &plan)...)
		if diags.HasError() {
			return
		}
		if _, err := r.upload(ctx, plan.NodeID.ValueString(), plan.ConfigurationXML.ValueString()); err != nil {
			diags.AddError("Unable to upload the configuration of node "+plan.NodeID.ValueString(), err.Error())
			return
		}
		plan.ID = plan.NodeID
		diags.Append(state.Set(ctx, &plan)...)
		return
	}
	var plan managerConfigurationModel
	diags.Append(get(ctx, &plan)...)
	if diags.HasError() {
		return
	}
	msg, err := r.upload(ctx, "", plan.ConfigurationXML.ValueString())
	if err != nil {
		diags.AddError("Unable to upload the manager configuration", err.Error())
		return
	}
	plan.ID = types.StringValue("manager")
	plan.Message = types.StringValue(msg)
	plan.LastUpdatedTimestamp = types.StringValue(nowRFC3339())
	diags.Append(state.Set(ctx, &plan)...)
}

func (r *configFileResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if !r.gate(ctx, &resp.Diagnostics) {
		return
	}
	if r.node {
		var state nodeConfigurationModel
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		if resp.Diagnostics.HasError() {
			return
		}
		node := state.ID.ValueString()
		xml, err := r.download(ctx, node)
		if isAPINotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		if err != nil {
			resp.Diagnostics.AddError("Unable to read the configuration of node "+node, err.Error())
			return
		}
		state.NodeID = types.StringValue(node)
		state.ConfigurationXML = keepStateText(state.ConfigurationXML, xml)
		resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
		return
	}
	var state managerConfigurationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	xml, err := r.download(ctx, "")
	if err != nil {
		resp.Diagnostics.AddError("Unable to read the manager configuration", err.Error())
		return
	}
	state.ID = types.StringValue("manager")
	state.ConfigurationXML = keepStateText(state.ConfigurationXML, xml)
	if state.Message.IsNull() {
		state.Message = types.StringValue("")
	}
	if state.LastUpdatedTimestamp.IsNull() {
		state.LastUpdatedTimestamp = types.StringValue("")
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *configFileResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
}

func (r *configFileResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if r.node {
		resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("node_id"), req.ID)...)
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), "manager")...)
}
