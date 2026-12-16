package internal

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Typed data sources of the manager, the cluster, the agents summary and the
// API user.

// --- data.wazuh_manager_info -------------------------------------------------

type managerInfoModel struct {
	ID              types.String `tfsdk:"id"`
	NodeID          types.String `tfsdk:"node_id"`
	Version         types.String `tfsdk:"version"`
	Type            types.String `tfsdk:"type"`
	Path            types.String `tfsdk:"path"`
	CompilationDate types.String `tfsdk:"compilation_date"`
	Result          types.String `tfsdk:"result"`
}

func newManagerInfoDataSource() datasource.DataSource {
	return &dataSource[managerInfoModel]{
		name: "manager_info",
		description: "Basic information of the manager or of a cluster node: version, type, installation path (GET /manager/info, " +
			"/cluster/{node_id}/info, or the local node on Wazuh 5.0).",
		attributes: map[string]schema.Attribute{
			"id":               dsComputed("Node name, or \"manager\"."),
			"node_id":          dsOptional(nodeParam.description),
			"version":          dsComputed("Wazuh version (e.g. \"v4.14.11\")."),
			"type":             dsComputed("Installation type (server)."),
			"path":             dsComputed("Installation directory."),
			"compilation_date": dsComputed("Build date of the manager."),
			"result":           dsComputed("Whole answer as JSON."),
		},
		read: func(ctx context.Context, c *APIClient, m *managerInfoModel, diags *diag.Diagnostics) {
			p, err := managerPath(ctx, c, m.NodeID.ValueString(), "info")
			if err != nil {
				diags.AddError("Unable to read the manager information", err.Error())
				return
			}
			out, err := doWazuhStrict[map[string]any](ctx, c, http.MethodGet, p, nil, nil)
			if err != nil {
				diags.AddError("Unable to read the manager information", err.Error())
				return
			}
			item := map[string]any{}
			if len(out.Data.AffectedItems) > 0 {
				item = out.Data.AffectedItems[0]
			}
			str := func(k string) types.String {
				if v, ok := item[k].(string); ok {
					return types.StringValue(v)
				}
				return types.StringValue("")
			}
			b, _ := json.Marshal(item)
			m.Version, m.Type, m.Path, m.CompilationDate = str("version"), str("type"), str("path"), str("compilation_date")
			m.Result = types.StringValue(string(b))
			m.ID = types.StringValue("manager")
			if m.NodeID.ValueString() != "" {
				m.ID = m.NodeID
			}
		},
	}
}

// --- data.wazuh_manager_status -----------------------------------------------

type managerStatusModel struct {
	ID         types.String `tfsdk:"id"`
	NodeID     types.String `tfsdk:"node_id"`
	Daemons    types.Map    `tfsdk:"daemons"`
	AllRunning types.Bool   `tfsdk:"all_running"`
	Ready      types.Bool   `tfsdk:"ready"`
	Running    types.List   `tfsdk:"running"`
}

func newManagerStatusDataSource() datasource.DataSource {
	return &dataSource[managerStatusModel]{
		name: "manager_status",
		description: "Status of the daemons of the manager or of a cluster node (GET /manager/status or /cluster/{node_id}/status), e.g. to " +
			"check a restart finished.",
		attributes: map[string]schema.Attribute{
			"id":          dsComputed("Node name, or \"manager\"."),
			"node_id":     dsOptional(nodeParam.description),
			"daemons":     schema.MapAttribute{Computed: true, ElementType: types.StringType, Description: "Status of each daemon (running, stopped, ...)."},
			"running":     dsStrings("Daemons that run."),
			"all_running": schema.BoolAttribute{Computed: true, Description: "Whether no daemon is starting, restarting or failed (stopped daemons are disabled ones)."},
			"ready":       schema.BoolAttribute{Computed: true, Description: "Wazuh 5.0: whether the node reports itself ready (every daemon has loaded its content, e.g. the vulnerability feed). Null on 4.x."},
		},
		read: func(ctx context.Context, c *APIClient, m *managerStatusModel, diags *diag.Diagnostics) {
			status, ready, err := daemonStatusReady(ctx, c, m.NodeID.ValueString())
			if err != nil {
				diags.AddError("Unable to read the manager status", err.Error())
				return
			}
			elems := map[string]attr.Value{}
			var running []string
			all := true
			for d, s := range status {
				elems[d] = types.StringValue(s)
				switch s {
				case "running", "running (not ready)":
					running = append(running, d)
				case "stopped":
				default:
					all = false
				}
			}
			sort.Strings(running)
			m.Daemons = types.MapValueMust(types.StringType, elems)
			m.Running = stringListValue(running)
			m.AllRunning = types.BoolValue(all && len(running) > 0)
			m.Ready = types.BoolNull()
			if ready != nil {
				m.Ready = types.BoolValue(*ready)
			}
			m.ID = types.StringValue("manager")
			if m.NodeID.ValueString() != "" {
				m.ID = m.NodeID
			}
		},
	}
}

// daemonStatus reads the status of every daemon of the manager or a node.
//
// Wazuh 4.x answers "daemon": "running" | "stopped" | ...; Wazuh 5.0 answers
// "daemon": {"running": bool, "ready": bool, ...} plus a "ready" flag of the
// node, which is reported separately (ready is false while, for example, the
// vulnerability feed updates, so it is no condition for a restart to be done).
func daemonStatus(ctx context.Context, c *APIClient, node string) (map[string]string, error) {
	status, _, err := daemonStatusReady(ctx, c, node)
	return status, err
}

func daemonStatusReady(ctx context.Context, c *APIClient, node string) (map[string]string, *bool, error) {
	p, err := managerPath(ctx, c, node, "status")
	if err != nil {
		return nil, nil, err
	}
	out, err := doWazuhStrict[map[string]json.RawMessage](ctx, c, http.MethodGet, p, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	status := map[string]string{}
	var ready *bool
	for _, item := range out.Data.AffectedItems {
		for d, raw := range item {
			var s string
			if json.Unmarshal(raw, &s) == nil {
				status[d] = s
				continue
			}
			var flag bool
			if json.Unmarshal(raw, &flag) == nil {
				if d == "ready" {
					ready = &flag
				}
				continue
			}
			var daemon struct {
				Running *bool `json:"running"`
				Ready   *bool `json:"ready"`
			}
			if json.Unmarshal(raw, &daemon) == nil && daemon.Running != nil {
				switch {
				case !*daemon.Running:
					status[d] = "stopped"
				case daemon.Ready != nil && !*daemon.Ready:
					status[d] = "running (not ready)"
				default:
					status[d] = "running"
				}
			}
		}
	}
	return status, ready, nil
}

// --- data.wazuh_cluster_status -----------------------------------------------

type clusterStatusModel struct {
	ID          types.String `tfsdk:"id"`
	Enabled     types.Bool   `tfsdk:"enabled"`
	Running     types.Bool   `tfsdk:"running"`
	Name        types.String `tfsdk:"name"`
	LocalNode   types.String `tfsdk:"local_node"`
	LocalType   types.String `tfsdk:"local_node_type"`
	Healthcheck types.String `tfsdk:"healthcheck"`
	LocalConfig types.String `tfsdk:"local_config"`
}

func newClusterStatusDataSource() datasource.DataSource {
	return &dataSource[clusterStatusModel]{
		name: "cluster_status",
		description: "Status of the Wazuh cluster (GET /cluster/status), the node that answers (GET /cluster/local/info), its cluster " +
			"configuration (GET /cluster/local/config) and the health of every node (GET /cluster/healthcheck). On a 4.x manager without " +
			"cluster only enabled and running are set.",
		attributes: map[string]schema.Attribute{
			"id":              dsComputed("Name of the cluster, or \"cluster\"."),
			"enabled":         schema.BoolAttribute{Computed: true, Description: "Whether the cluster is enabled."},
			"running":         schema.BoolAttribute{Computed: true, Description: "Whether the cluster daemon runs."},
			"name":            dsComputed("Name of the cluster."),
			"local_node":      dsComputed("Name of the node that answers the API."),
			"local_node_type": dsComputed("Type of that node (master or worker)."),
			"healthcheck":     dsComputed("Health of every node as JSON (connection, synchronization, agents)."),
			"local_config": schema.StringAttribute{
				Computed: true, Sensitive: true,
				Description: "Cluster configuration of the local node as JSON. The key is in clear only for users with cluster:read_secrets (Wazuh 5.0).",
			},
		},
		read: func(ctx context.Context, c *APIClient, m *clusterStatusModel, diags *diag.Diagnostics) {
			var status struct {
				Data struct {
					Enabled string `json:"enabled"`
					Running string `json:"running"`
				} `json:"data"`
			}
			if err := doJSON(ctx, c, http.MethodGet, "/cluster/status", nil, nil, &status); err != nil {
				diags.AddError("Unable to read the cluster status", err.Error())
				return
			}
			m.Enabled = types.BoolValue(status.Data.Enabled == "yes")
			m.Running = types.BoolValue(status.Data.Running == "yes")
			m.ID = types.StringValue("cluster")
			for _, a := range []*types.String{&m.Name, &m.LocalNode, &m.LocalType, &m.Healthcheck, &m.LocalConfig} {
				*a = types.StringValue("")
			}
			if status.Data.Running != "yes" {
				return
			}
			info, err := doWazuhStrict[struct {
				Node    string `json:"node"`
				Cluster string `json:"cluster"`
				Type    string `json:"type"`
			}](ctx, c, http.MethodGet, "/cluster/local/info", nil, nil)
			if err != nil {
				diags.AddError("Unable to read the local node", err.Error())
				return
			}
			if len(info.Data.AffectedItems) > 0 {
				it := info.Data.AffectedItems[0]
				m.Name, m.LocalNode, m.LocalType = types.StringValue(it.Cluster), types.StringValue(it.Node), types.StringValue(it.Type)
				m.ID = types.StringValue(it.Cluster)
			}
			for target, p := range map[*types.String]string{&m.Healthcheck: "/cluster/healthcheck", &m.LocalConfig: "/cluster/local/config"} {
				result, _, err := readJSON(ctx, c, p, nil, false)
				if err != nil {
					diags.AddError("Unable to read "+p, err.Error())
					return
				}
				*target = types.StringValue(result)
			}
		},
	}
}

// --- data.wazuh_agents_summary -----------------------------------------------

type agentsSummaryModel struct {
	ID               types.String `tfsdk:"id"`
	Total            types.Int64  `tfsdk:"total"`
	Active           types.Int64  `tfsdk:"active"`
	Disconnected     types.Int64  `tfsdk:"disconnected"`
	NeverConnected   types.Int64  `tfsdk:"never_connected"`
	Pending          types.Int64  `tfsdk:"pending"`
	ConfigSynced     types.Int64  `tfsdk:"configuration_synced"`
	ConfigNotSynced  types.Int64  `tfsdk:"configuration_not_synced"`
	OperatingSystems types.List   `tfsdk:"operating_systems"`
	Summary          types.String `tfsdk:"summary"`
	Overview         types.String `tfsdk:"overview"`
}

func newAgentsSummaryDataSource() datasource.DataSource {
	return &dataSource[agentsSummaryModel]{
		name: "agents_summary",
		description: "Summary of the agents: connection and configuration status (GET /agents/summary/status), operating systems " +
			"(GET /agents/summary/os), the summary by group, OS and version (GET /agents/summary) and the overview (GET /overview/agents).",
		attributes: map[string]schema.Attribute{
			"id":                       dsComputed("Always \"agents_summary\"."),
			"total":                    dsInt("Number of agents."),
			"active":                   dsInt("Active agents."),
			"disconnected":             dsInt("Disconnected agents."),
			"never_connected":          dsInt("Agents that never connected."),
			"pending":                  dsInt("Agents pending."),
			"configuration_synced":     dsInt("Agents with the current group configuration."),
			"configuration_not_synced": dsInt("Agents without the current group configuration."),
			"operating_systems":        dsStrings("Operating system platforms of the agents."),
			"summary":                  dsComputed("Summary by group, OS and version as JSON (GET /agents/summary)."),
			"overview":                 dsComputed("Overview of the agents as JSON (GET /overview/agents)."),
		},
		read: func(ctx context.Context, c *APIClient, m *agentsSummaryModel, diags *diag.Diagnostics) {
			var status struct {
				Data struct {
					Connection    map[string]int64 `json:"connection"`
					Configuration struct {
						Synced    int64 `json:"synced"`
						NotSynced int64 `json:"not_synced"`
					} `json:"configuration"`
				} `json:"data"`
			}
			if err := doJSON(ctx, c, http.MethodGet, "/agents/summary/status", nil, nil, &status); err != nil {
				diags.AddError("Unable to read the agents summary", err.Error())
				return
			}
			conn := status.Data.Connection
			m.Total, m.Active = types.Int64Value(conn["total"]), types.Int64Value(conn["active"])
			m.Disconnected, m.NeverConnected = types.Int64Value(conn["disconnected"]), types.Int64Value(conn["never_connected"])
			m.Pending = types.Int64Value(conn["pending"])
			m.ConfigSynced = types.Int64Value(status.Data.Configuration.Synced)
			m.ConfigNotSynced = types.Int64Value(status.Data.Configuration.NotSynced)

			oses, err := doWazuh[string](ctx, c, http.MethodGet, "/agents/summary/os", nil, nil)
			if err != nil {
				diags.AddError("Unable to read the operating systems of the agents", err.Error())
				return
			}
			m.OperatingSystems = stringListValue(oses.Data.AffectedItems)
			for target, p := range map[*types.String]string{&m.Summary: "/agents/summary", &m.Overview: "/overview/agents"} {
				result, _, err := readJSON(ctx, c, p, nil, false)
				if err != nil {
					diags.AddError("Unable to read "+p, err.Error())
					return
				}
				*target = types.StringValue(result)
			}
			m.ID = types.StringValue("agents_summary")
		},
	}
}

// --- data.wazuh_current_user -------------------------------------------------

type currentUserModel struct {
	ID         types.String `tfsdk:"id"`
	Username   types.String `tfsdk:"username"`
	AllowRunAs types.Bool   `tfsdk:"allow_run_as"`
	Roles      types.List   `tfsdk:"roles"`
	Policies   types.String `tfsdk:"policies"`
}

func newCurrentUserDataSource() datasource.DataSource {
	return &dataSource[currentUserModel]{
		name: "current_user",
		description: "The API user the provider authenticates as (GET /security/users/me) and its effective permissions " +
			"(GET /security/users/me/policies), e.g. to check a precondition before managing RBAC.",
		attributes: map[string]schema.Attribute{
			"id":           dsComputed("Numeric ID of the user."),
			"username":     dsComputed("Name of the user."),
			"allow_run_as": schema.BoolAttribute{Computed: true, Description: "Whether the user may log in with an authorization context."},
			"roles":        dsStrings("Names of the roles of the user."),
			"policies":     dsComputed("Effective permissions as JSON: the actions with the resources and effect for each."),
		},
		read: func(ctx context.Context, c *APIClient, m *currentUserModel, diags *diag.Diagnostics) {
			me, err := doWazuhStrict[struct {
				ID         json.Number `json:"id"`
				Username   string      `json:"username"`
				AllowRunAs bool        `json:"allow_run_as"`
				Roles      []struct {
					Name string `json:"name"`
				} `json:"roles"`
			}](ctx, c, http.MethodGet, "/security/users/me", nil, nil)
			if err != nil || len(me.Data.AffectedItems) == 0 {
				diags.AddError("Unable to read the current user", errText(err, "no user returned"))
				return
			}
			u := me.Data.AffectedItems[0]
			roles := make([]string, 0, len(u.Roles))
			for _, r := range u.Roles {
				roles = append(roles, r.Name)
			}
			policies, _, err := readJSON(ctx, c, "/security/users/me/policies", nil, false)
			if err != nil {
				diags.AddError("Unable to read the permissions of the current user", err.Error())
				return
			}
			m.ID, m.Username, m.AllowRunAs = types.StringValue(u.ID.String()), types.StringValue(u.Username), types.BoolValue(u.AllowRunAs)
			m.Roles, m.Policies = stringListValue(roles), types.StringValue(policies)
		},
	}
}

// --- data.wazuh_manager_version_check (4.x) ----------------------------------

type versionCheckModel struct {
	ID              types.String `tfsdk:"id"`
	CurrentVersion  types.String `tfsdk:"current_version"`
	UpdateCheck     types.Bool   `tfsdk:"update_check"`
	LastCheckDate   types.String `tfsdk:"last_check_date"`
	LatestPatch     types.String `tfsdk:"latest_patch"`
	LatestMinor     types.String `tfsdk:"latest_minor"`
	LatestMajor     types.String `tfsdk:"latest_major"`
	UpdateAvailable types.Bool   `tfsdk:"update_available"`
}

func newManagerVersionCheckDataSource() datasource.DataSource {
	return &dataSource[versionCheckModel]{
		name:        "manager_version_check",
		description: "Available Wazuh updates, as the manager last checked them (GET /manager/version/check). Wazuh 4.x only.",
		wazuh4Only:  hintRemoved,
		attributes: map[string]schema.Attribute{
			"id":               dsComputed("Always \"version_check\"."),
			"current_version":  dsComputed("Version the manager runs."),
			"update_check":     schema.BoolAttribute{Computed: true, Description: "Whether the manager checks for updates."},
			"last_check_date":  dsComputed("Time of the last check."),
			"latest_patch":     dsComputed("Newest patch release (empty when none is newer)."),
			"latest_minor":     dsComputed("Newest minor release (empty when none is newer)."),
			"latest_major":     dsComputed("Newest major release (empty when none is newer)."),
			"update_available": schema.BoolAttribute{Computed: true, Description: "Whether a newer release exists."},
		},
		read: func(ctx context.Context, c *APIClient, m *versionCheckModel, diags *diag.Diagnostics) {
			type release struct {
				Tag string `json:"tag"`
			}
			var out struct {
				Data struct {
					CurrentVersion string  `json:"current_version"`
					UpdateCheck    bool    `json:"update_check"`
					LastCheckDate  string  `json:"last_check_date"`
					Patch          release `json:"last_available_patch"`
					Minor          release `json:"last_available_minor"`
					Major          release `json:"last_available_major"`
				} `json:"data"`
			}
			if err := doJSON(ctx, c, http.MethodGet, "/manager/version/check", nil, nil, &out); err != nil {
				diags.AddError("Unable to read the available updates", err.Error())
				return
			}
			d := out.Data
			m.ID = types.StringValue("version_check")
			m.CurrentVersion, m.UpdateCheck, m.LastCheckDate = types.StringValue(d.CurrentVersion), types.BoolValue(d.UpdateCheck), types.StringValue(d.LastCheckDate)
			m.LatestPatch, m.LatestMinor, m.LatestMajor = types.StringValue(d.Patch.Tag), types.StringValue(d.Minor.Tag), types.StringValue(d.Major.Tag)
			m.UpdateAvailable = types.BoolValue(d.Patch.Tag != "" || d.Minor.Tag != "" || d.Major.Tag != "")
		},
	}
}
