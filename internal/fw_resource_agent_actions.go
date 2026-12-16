package internal

import (
	"context"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// The agent action resources: restart, reconnect and upgrade requests.

// --- wazuh_agent_restart -----------------------------------------------------

type agentRestartModel struct {
	actionTriggers
	ID         types.String `tfsdk:"id"`
	AgentsList types.List   `tfsdk:"agents_list"`
	actionResultCode
}

func newAgentRestartResource() resource.Resource {
	return &actionResource[agentRestartModel]{spec: actionSpec[agentRestartModel]{
		name: "agent_restart",
		description: "Restarts Wazuh agents (PUT /agents/restart, or PUT /agents/{agent_id}/restart for a single agent). " +
			"The restart is sent when the resource is created and again whenever agents_list changes; destroying the resource does nothing.",
		attributes: mergeAttributes(map[string]schema.Attribute{
			"id":          idAttribute("Time the restart was requested."),
			"triggers":    triggersAttribute(),
			"agents_list": stringListAttribute("IDs of the agents to restart (e.g. [\"001\", \"002\"]). Omit to restart every agent.", false, true),
		}, resultAttributes("agents", true)),
		run: func(ctx context.Context, c *APIClient, m *agentRestartModel, diags *diag.Diagnostics) {
			ids := stringList(ctx, m.AgentsList, diags)
			if diags.HasError() {
				return
			}
			path, query := "/agents/restart", values()
			switch len(ids) {
			case 0:
			case 1:
				path = "/agents/" + pathEscape(ids[0]) + "/restart"
			default:
				query.Set("agents_list", joinIDs(ids))
			}
			out, err := doWazuh[any](ctx, c, http.MethodPut, path, query, nil)
			if err != nil {
				diags.AddError("Unable to restart agents", err.Error())
				return
			}
			actionFailure(out, "Restarting agents", diags)
			recordResultCode(&m.actionResultCode, out)
			m.ID = types.StringValue(nowCompact())
		},
	}}
}

// --- wazuh_agent_restart_group -----------------------------------------------

type agentRestartGroupModel struct {
	actionTriggers
	ID      types.String `tfsdk:"id"`
	GroupID types.String `tfsdk:"group_id"`
	actionResultCode
}

func newAgentRestartGroupResource() resource.Resource {
	return &actionResource[agentRestartGroupModel]{spec: actionSpec[agentRestartGroupModel]{
		name: "agent_restart_group",
		description: "Restarts every agent of a group (PUT /agents/group/{group_id}/restart). " +
			"The restart is sent when the resource is created and again whenever group_id changes.",
		attributes: mergeAttributes(map[string]schema.Attribute{
			"id":       idAttribute("Group and time of the restart (<group_id>-<timestamp>)."),
			"triggers": triggersAttribute(),
			"group_id": requiredString("Name of the group whose agents are restarted.", true),
		}, resultAttributes("agents", true)),
		run: func(ctx context.Context, c *APIClient, m *agentRestartGroupModel, diags *diag.Diagnostics) {
			group := m.GroupID.ValueString()
			out, err := doWazuh[any](ctx, c, http.MethodPut, "/agents/group/"+pathEscape(group)+"/restart", nil, nil)
			if err != nil {
				diags.AddError("Unable to restart the agents of group "+group, err.Error())
				return
			}
			actionFailure(out, "Restarting the agents of group "+group, diags)
			recordResultCode(&m.actionResultCode, out)
			m.ID = types.StringValue(group + "-" + nowCompact())
		},
	}}
}

// --- wazuh_agent_reconnect ---------------------------------------------------

type agentReconnectModel struct {
	actionTriggers
	ID         types.String `tfsdk:"id"`
	AgentsList types.List   `tfsdk:"agents_list"`
	actionResultCode
}

func newAgentReconnectResource() resource.Resource {
	return &actionResource[agentReconnectModel]{spec: actionSpec[agentReconnectModel]{
		name: "agent_reconnect",
		description: "Forces Wazuh agents to reconnect to the manager (PUT /agents/reconnect). Wazuh 4.x only: " +
			"Wazuh 5.0 removed the endpoint (agents connect over HTTPS and reconnect by themselves).",
		wazuh4Only: "Agents of Wazuh 5.0 reconnect over HTTPS by themselves; use wazuh_agent_reload or wazuh_agent_restart instead.",
		attributes: mergeAttributes(map[string]schema.Attribute{
			"id":          idAttribute("Time the reconnection was requested."),
			"triggers":    triggersAttribute(),
			"agents_list": stringListAttribute("IDs of the agents to reconnect. Omit to reconnect every agent.", false, true),
		}, resultAttributes("agents", true)),
		run: func(ctx context.Context, c *APIClient, m *agentReconnectModel, diags *diag.Diagnostics) {
			ids := stringList(ctx, m.AgentsList, diags)
			if diags.HasError() {
				return
			}
			out, err := doWazuh[any](ctx, c, http.MethodPut, "/agents/reconnect", values("agents_list", joinIDs(ids)), nil)
			if err != nil {
				diags.AddError("Unable to reconnect agents", err.Error())
				return
			}
			actionFailure(out, "Reconnecting agents", diags)
			recordResultCode(&m.actionResultCode, out)
			m.ID = types.StringValue(nowCompact())
		},
	}}
}

// --- wazuh_agent_node_restart ------------------------------------------------

type agentNodeRestartModel struct {
	actionTriggers
	ID     types.String `tfsdk:"id"`
	NodeID types.String `tfsdk:"node_id"`
	actionResultCode
}

func newAgentNodeRestartResource() resource.Resource {
	return &actionResource[agentNodeRestartModel]{spec: actionSpec[agentNodeRestartModel]{
		name:        "agent_node_restart",
		description: "Restarts every agent connected to a cluster node (PUT /agents/node/{node_id}/restart). Wazuh 4.x only.",
		wazuh4Only:  "Use wazuh_agent_restart with the IDs of the node's agents (data source wazuh_agents with node_name).",
		attributes: mergeAttributes(map[string]schema.Attribute{
			"id":       idAttribute("Node and time of the restart (<node_id>-<timestamp>)."),
			"triggers": triggersAttribute(),
			"node_id":  requiredString("Name of the cluster node whose agents are restarted.", true),
		}, resultAttributes("agents", true)),
		run: func(ctx context.Context, c *APIClient, m *agentNodeRestartModel, diags *diag.Diagnostics) {
			node := m.NodeID.ValueString()
			out, err := doWazuh[any](ctx, c, http.MethodPut, "/agents/node/"+pathEscape(node)+"/restart", nil, nil)
			if err != nil {
				diags.AddError("Unable to restart the agents of node "+node, err.Error())
				return
			}
			actionFailure(out, "Restarting the agents of node "+node, diags)
			recordResultCode(&m.actionResultCode, out)
			m.ID = types.StringValue(node + "-" + nowCompact())
		},
	}}
}

// --- wazuh_agent_upgrade / wazuh_agent_upgrade_custom ------------------------

type upgradeTask struct {
	Agent  string `json:"agent"`
	TaskID int64  `json:"task_id"`
}

var upgradeTaskType = types.ObjectType{AttrTypes: map[string]attr.Type{"agent": types.StringType, "task_id": types.Int64Type}}

func upgradeTasksValue(items []upgradeTask) types.List {
	elems := make([]attr.Value, 0, len(items))
	for _, it := range items {
		elems = append(elems, types.ObjectValueMust(upgradeTaskType.AttrTypes, map[string]attr.Value{
			"agent":   types.StringValue(it.Agent),
			"task_id": types.Int64Value(it.TaskID),
		}))
	}
	return types.ListValueMust(upgradeTaskType, elems)
}

func affectedItemsAttribute() schema.ListAttribute {
	return schema.ListAttribute{
		Computed:    true,
		ElementType: upgradeTaskType,
		Description: "Agents an upgrade task was created for, with the task ID (agent, task_id).",
	}
}

type agentUpgradeModel struct {
	actionTriggers
	ID             types.String `tfsdk:"id"`
	AgentsList     types.List   `tfsdk:"agents_list"`
	WPKRepo        types.String `tfsdk:"wpk_repo"`
	UpgradeVersion types.String `tfsdk:"upgrade_version"`
	UseHTTP        types.Bool   `tfsdk:"use_http"`
	Force          types.Bool   `tfsdk:"force"`
	PackageType    types.String `tfsdk:"package_type"`
	AffectedItems  types.List   `tfsdk:"affected_items"`
	actionResultCode
}

func newAgentUpgradeResource() resource.Resource {
	return &actionResource[agentUpgradeModel]{spec: actionSpec[agentUpgradeModel]{
		name: "agent_upgrade",
		description: "Upgrades Wazuh agents from a WPK repository (PUT /agents/upgrade). The upgrade tasks are created when the resource " +
			"is created and again whenever an argument changes.",
		attributes: mergeAttributes(map[string]schema.Attribute{
			"id":              idAttribute("Time the upgrade was requested."),
			"triggers":        triggersAttribute(),
			"agents_list":     stringListAttribute("IDs of the agents to upgrade (e.g. [\"001\", \"002\"]), or [\"all\"] for every agent.", true, true),
			"wpk_repo":        optionalString("WPK repository to download the packages from. Empty uses the Wazuh default.", true),
			"upgrade_version": optionalString("Wazuh version to upgrade to (e.g. \"4.14.1\"). Empty upgrades to the manager's version.", true),
			"use_http":        optionalBool("Download the WPK over HTTP instead of HTTPS.", false, true),
			"force":           optionalBool("Upgrade even when the agent already runs the requested version or a newer one.", false, true),
			"package_type":    optionalString("Package type of the upgrade (\"rpm\" or \"deb\"). Empty lets the manager choose.", true),
			"affected_items":  affectedItemsAttribute(),
		}, resultAttributes("agents", true)),
		run: func(ctx context.Context, c *APIClient, m *agentUpgradeModel, diags *diag.Diagnostics) {
			ids := stringList(ctx, m.AgentsList, diags)
			if diags.HasError() {
				return
			}
			if len(ids) == 0 {
				diags.AddError("Missing agents", "agents_list must name at least one agent ID, or \"all\".")
				return
			}
			q := values("agents_list", joinIDs(ids), "wpk_repo", m.WPKRepo.ValueString(),
				"upgrade_version", m.UpgradeVersion.ValueString(), "package_type", m.PackageType.ValueString())
			q.Set("use_http", boolQuery(m.UseHTTP.ValueBool()))
			q.Set("force", boolQuery(m.Force.ValueBool()))
			out, err := doWazuh[upgradeTask](ctx, c, http.MethodPut, "/agents/upgrade", q, nil)
			if err != nil {
				diags.AddError("Unable to upgrade agents", err.Error())
				return
			}
			actionFailure(out, "Upgrading agents", diags)
			recordResultCode(&m.actionResultCode, out)
			m.AffectedItems = upgradeTasksValue(out.Data.AffectedItems)
			m.ID = types.StringValue(nowCompact())
		},
	}}
}

type agentUpgradeCustomModel struct {
	actionTriggers
	ID            types.String `tfsdk:"id"`
	AgentsList    types.List   `tfsdk:"agents_list"`
	FilePath      types.String `tfsdk:"file_path"`
	Installer     types.String `tfsdk:"installer"`
	AffectedItems types.List   `tfsdk:"affected_items"`
	actionResultCode
}

func newAgentUpgradeCustomResource() resource.Resource {
	return &actionResource[agentUpgradeCustomModel]{spec: actionSpec[agentUpgradeCustomModel]{
		name: "agent_upgrade_custom",
		description: "Upgrades Wazuh agents with a WPK file stored on the manager (PUT /agents/upgrade_custom). The upgrade tasks are " +
			"created when the resource is created and again whenever an argument changes.",
		attributes: mergeAttributes(map[string]schema.Attribute{
			"id":             idAttribute("Time the upgrade was requested."),
			"triggers":       triggersAttribute(),
			"agents_list":    stringListAttribute("IDs of the agents to upgrade (e.g. [\"001\", \"002\"]), or [\"all\"] for every agent.", true, true),
			"file_path":      requiredString("Path of the WPK file on the manager (inside the Wazuh installation directory).", true),
			"installer":      optionalString("Installation script of the WPK (e.g. upgrade.sh or upgrade.bat). Empty uses the Wazuh default.", true),
			"affected_items": affectedItemsAttribute(),
		}, resultAttributes("agents", true)),
		run: func(ctx context.Context, c *APIClient, m *agentUpgradeCustomModel, diags *diag.Diagnostics) {
			ids := stringList(ctx, m.AgentsList, diags)
			if diags.HasError() {
				return
			}
			if len(ids) == 0 {
				diags.AddError("Missing agents", "agents_list must name at least one agent ID, or \"all\".")
				return
			}
			q := values("agents_list", joinIDs(ids), "file_path", m.FilePath.ValueString(), "installer", m.Installer.ValueString())
			out, err := doWazuh[upgradeTask](ctx, c, http.MethodPut, "/agents/upgrade_custom", q, nil)
			if err != nil {
				diags.AddError("Unable to upgrade agents", err.Error())
				return
			}
			actionFailure(out, "Upgrading agents", diags)
			recordResultCode(&m.actionResultCode, out)
			m.AffectedItems = upgradeTasksValue(out.Data.AffectedItems)
			m.ID = types.StringValue(nowCompact())
		},
	}}
}
