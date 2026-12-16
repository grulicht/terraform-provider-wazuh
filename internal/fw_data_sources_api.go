package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// jsonDataSource exposes a read endpoint of the Wazuh API whose answer has no
// stable shape worth typing (statistics, logs, inventories, MITRE, ...): the
// answer is the attribute "result" (JSON, decode it with jsondecode()) and
// "total" the number of items. Arbitrary Wazuh query parameters (q, search,
// select, sort, ...) go in "query".

type jsonParam struct {
	name        string
	description string
	required    bool
	oneOf       []string
}

type jsonDataSource struct {
	name        string
	description string
	params      []jsonParam
	wazuh4Only  string
	wazuh5Only  bool
	// paged lists every item with offset/limit; otherwise the "data" of
	// one answer (its affected_items when it has them) is the result.
	paged bool
	// resolve returns the path and query for the parameter values.
	resolve func(ctx context.Context, c *APIClient, v map[string]string) (string, url.Values, error)
	client  *APIClient
}

var _ datasource.DataSourceWithConfigure = (*jsonDataSource)(nil)

func (d *jsonDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + d.name
}

func (d *jsonDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	attrs := map[string]schema.Attribute{
		"id": dsComputed("Name of the data source and its parameters."),
		"query": schema.MapAttribute{
			Optional:    true,
			ElementType: types.StringType,
			Description: "Additional query parameters of the Wazuh API (e.g. q, search, select, sort).",
		},
		"result": dsComputed("Answer of the Wazuh API as JSON (decode it with jsondecode()): the list of items, or the object the endpoint returns."),
		"total":  dsInt("Number of items (1 for an endpoint that returns one object)."),
	}
	for _, p := range d.params {
		a := schema.StringAttribute{Optional: !p.required, Required: p.required, Description: p.description}
		if len(p.oneOf) > 0 {
			a.Validators = []validator.String{stringvalidator.OneOf(p.oneOf...)}
			a.Description += " One of: " + strings.Join(p.oneOf, ", ") + "."
		}
		attrs[p.name] = a
	}
	resp.Schema = schema.Schema{Description: d.description, Attributes: attrs}
}

func (d *jsonDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (d *jsonDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	typeName := "data.wazuh_" + d.name
	if d.wazuh4Only != "" && !requireWazuh4(ctx, d.client, typeName, d.wazuh4Only, &resp.Diagnostics) {
		return
	}
	if d.wazuh5Only && !requireWazuh5(ctx, d.client, typeName, &resp.Diagnostics) {
		return
	}
	v := map[string]string{}
	idParts := []string{d.name}
	for _, p := range d.params {
		var s types.String
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root(p.name), &s)...)
		v[p.name] = s.ValueString()
		if s.ValueString() != "" {
			idParts = append(idParts, s.ValueString())
		}
	}
	var extra types.Map
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("query"), &extra)...)
	userQuery := stringMap(ctx, extra, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	p, q, err := d.resolve(ctx, d.client, v)
	if err != nil {
		resp.Diagnostics.AddError("Unable to read "+typeName, err.Error())
		return
	}
	if q == nil {
		q = url.Values{}
	}
	for k, val := range userQuery {
		q.Set(k, val)
	}

	result, total, err := readJSON(ctx, d.client, p, q, d.paged)
	if err != nil {
		resp.Diagnostics.AddError("Unable to read "+typeName, err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), strings.Join(idParts, "/"))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("query"), extra)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("result"), result)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("total"), total)...)
	for _, p := range d.params {
		val := types.StringNull()
		if v[p.name] != "" {
			val = types.StringValue(v[p.name])
		}
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(p.name), val)...)
	}
}

// unpaged matches the list endpoints that take no offset and limit (Wazuh
// refuses them with 400 "Extra query parameter(s) limit,offset not in spec").
var unpaged = regexp.MustCompile(`(/syscollector/[^/]+/(os|hardware)|/last_scan|/logs/summary|/mitre/metadata)$`)

// readJSON reads an endpoint and returns its items (or data object) as
// normalized JSON and their number. A paged endpoint is read page by page,
// unless the query sets its own limit.
func readJSON(ctx context.Context, c *APIClient, p string, q url.Values, paged bool) (string, int64, error) {
	if paged && !unpaged.MatchString(p) {
		if q.Get("limit") == "" {
			items, err := listAll[json.RawMessage](ctx, c, p, q)
			if err != nil {
				return "", 0, err
			}
			if items == nil {
				items = []json.RawMessage{}
			}
			b, err := json.Marshal(items)
			return string(b), int64(len(items)), err
		}
	}
	var out struct {
		Data json.RawMessage `json:"data"`
	}
	if err := doJSON(ctx, c, http.MethodGet, p, q, nil, &out); err != nil {
		return "", 0, err
	}
	var env wazuhData[json.RawMessage]
	if json.Unmarshal(out.Data, &env) == nil && env.AffectedItems != nil {
		if len(env.FailedItems) > 0 && len(env.AffectedItems) == 0 {
			return "", 0, (&wazuhError{Failed: env.FailedItems})
		}
		b, err := json.Marshal(env.AffectedItems)
		return string(b), int64(len(env.AffectedItems)), err
	}
	if len(out.Data) == 0 || string(out.Data) == "null" {
		return "{}", 0, nil
	}
	n, err := normalizeJSON(string(out.Data))
	return n, 1, err
}

func stringMap(ctx context.Context, m types.Map, diags *diag.Diagnostics) map[string]string {
	out := map[string]string{}
	if m.IsNull() || m.IsUnknown() {
		return out
	}
	diags.Append(m.ElementsAs(ctx, &out, false)...)
	return out
}

// localNode returns the name of the node that answers the API (Wazuh 5.0
// has no manager endpoints without a node).
func localNode(ctx context.Context, c *APIClient) (string, error) {
	out, err := doWazuhStrict[struct {
		Node string `json:"node"`
	}](ctx, c, http.MethodGet, "/cluster/local/info", nil, nil)
	if err != nil {
		return "", err
	}
	if len(out.Data.AffectedItems) == 0 || out.Data.AffectedItems[0].Node == "" {
		return "", fmt.Errorf("GET /cluster/local/info returned no node name")
	}
	return out.Data.AffectedItems[0].Node, nil
}

// managerPath is the path of a manager endpoint: /cluster/{node}/<suffix>
// for a node, else /manager/<suffix> on Wazuh 4.x and the local node's
// /cluster/{node}/<suffix> on Wazuh 5.0.
func managerPath(ctx context.Context, c *APIClient, node, suffix string) (string, error) {
	if node != "" {
		return "/cluster/" + pathEscape(node) + "/" + suffix, nil
	}
	major, err := c.majorVersion(ctx)
	if err != nil {
		return "", err
	}
	if major < 5 {
		return "/manager/" + suffix, nil
	}
	if node, err = localNode(ctx, c); err != nil {
		return "", err
	}
	return "/cluster/" + pathEscape(node) + "/" + suffix, nil
}

var nodeParam = jsonParam{name: "node_id", description: "Cluster node to read. Omit for the manager the API runs on (a standalone 4.x manager, or the local node of a cluster)."}

func fixedPath(p string) func(context.Context, *APIClient, map[string]string) (string, url.Values, error) {
	return func(context.Context, *APIClient, map[string]string) (string, url.Values, error) { return p, nil, nil }
}

func jsonDataSources() []func() datasource.DataSource {
	syscollector := []string{"hardware", "os", "packages", "processes", "ports", "netaddr", "netiface", "netproto", "hotfixes", "services", "users", "groups", "browser_extensions"}
	experimental := map[string]bool{"hardware": true, "os": true, "packages": true, "processes": true, "ports": true, "netaddr": true, "netiface": true, "netproto": true, "hotfixes": true}
	mitre := []string{"techniques", "tactics", "groups", "mitigations", "software", "references", "metadata"}
	defs := []*jsonDataSource{
		// --- agents ---
		{
			name:        "syscollector",
			description: "System inventory of agents (GET /syscollector/{agent_id}/{type}, or GET /experimental/syscollector/{type} for every agent). Wazuh 4.x only: Wazuh 5.0 stores the inventory in the Wazuh indexer.",
			wazuh4Only:  "Wazuh 5.0 stores the system inventory in the Wazuh indexer.",
			paged:       true,
			params: []jsonParam{
				{name: "type", description: "Inventory to read.", required: true, oneOf: syscollector},
				{name: "agent_id", description: "Agent to read. Omit to read every agent (hardware, os, packages, processes, ports, netaddr, netiface, netproto and hotfixes only)."},
			},
			resolve: func(_ context.Context, _ *APIClient, v map[string]string) (string, url.Values, error) {
				if v["agent_id"] != "" {
					return "/syscollector/" + pathEscape(v["agent_id"]) + "/" + v["type"], nil, nil
				}
				if !experimental[v["type"]] {
					return "", nil, fmt.Errorf("the inventory %q needs agent_id", v["type"])
				}
				return "/experimental/syscollector/" + v["type"], nil, nil
			},
		},
		{
			name:        "sca",
			description: "Security configuration assessment of an agent: its policies (GET /sca/{agent_id}) or the checks of one policy (GET /sca/{agent_id}/checks/{policy_id}). Wazuh 4.x only.",
			wazuh4Only:  "Wazuh 5.0 stores the SCA results in the Wazuh indexer.",
			paged:       true,
			params: []jsonParam{
				{name: "agent_id", description: "Agent to read.", required: true},
				{name: "policy_id", description: "Policy whose checks to read. Omit to list the policies."},
			},
			resolve: func(_ context.Context, _ *APIClient, v map[string]string) (string, url.Values, error) {
				if v["policy_id"] != "" {
					return "/sca/" + pathEscape(v["agent_id"]) + "/checks/" + pathEscape(v["policy_id"]), nil, nil
				}
				return "/sca/" + pathEscape(v["agent_id"]), nil, nil
			},
		},
		{
			name:        "ciscat_results",
			description: "CIS-CAT results of an agent (GET /ciscat/{agent_id}/results) or of every agent (GET /experimental/ciscat/results). Wazuh 4.x only.",
			wazuh4Only:  hintRemoved,
			paged:       true,
			params:      []jsonParam{{name: "agent_id", description: "Agent to read. Omit for every agent."}},
			resolve: func(_ context.Context, _ *APIClient, v map[string]string) (string, url.Values, error) {
				if v["agent_id"] != "" {
					return "/ciscat/" + pathEscape(v["agent_id"]) + "/results", nil, nil
				}
				return "/experimental/ciscat/results", nil, nil
			},
		},
		{
			name:        "scan_findings",
			description: "Findings of the rootcheck or syscheck (FIM) scans of an agent (GET /{scan}/{agent_id}), or the time of its last scan (GET /{scan}/{agent_id}/last_scan). Wazuh 4.x only.",
			wazuh4Only:  "Wazuh 5.0 stores the findings in the Wazuh indexer.",
			paged:       true,
			params: []jsonParam{
				{name: "scan", description: "Scan to read.", required: true, oneOf: []string{"rootcheck", "syscheck"}},
				{name: "agent_id", description: "Agent to read.", required: true},
				{name: "view", description: "findings (default) or last_scan.", oneOf: []string{"findings", "last_scan"}},
			},
			resolve: func(_ context.Context, _ *APIClient, v map[string]string) (string, url.Values, error) {
				p := "/" + v["scan"] + "/" + pathEscape(v["agent_id"])
				if v["view"] == "last_scan" {
					p += "/last_scan"
				}
				return p, nil, nil
			},
		},
		{
			name:        "agent_configuration",
			description: "Active configuration of an agent component (GET /agents/{agent_id}/config/{component}/{configuration}). Wazuh 4.x only.",
			wazuh4Only:  hintRemoved,
			params: []jsonParam{
				{name: "agent_id", description: "Agent to read.", required: true},
				{name: "component", description: "Component (e.g. agent, logcollector, syscheck, wmodules).", required: true},
				{name: "configuration", description: "Configuration of the component (e.g. client, localfile, syscheck, wmodules).", required: true},
			},
			resolve: func(_ context.Context, _ *APIClient, v map[string]string) (string, url.Values, error) {
				return "/agents/" + pathEscape(v["agent_id"]) + "/config/" + pathEscape(v["component"]) + "/" + pathEscape(v["configuration"]), nil, nil
			},
		},
		{
			name:        "agent_stats",
			description: "Statistics of an agent: of its daemons (GET /agents/{agent_id}/daemons/stats) or of a component (GET /agents/{agent_id}/stats/{component}). Wazuh 4.x only.",
			wazuh4Only:  hintRemoved,
			params: []jsonParam{
				{name: "agent_id", description: "Agent to read.", required: true},
				{name: "component", description: "Component (logcollector or agent). Omit for the daemon statistics.", oneOf: []string{"logcollector", "agent"}},
			},
			resolve: func(_ context.Context, _ *APIClient, v map[string]string) (string, url.Values, error) {
				if v["component"] != "" {
					return "/agents/" + pathEscape(v["agent_id"]) + "/stats/" + v["component"], nil, nil
				}
				return "/agents/" + pathEscape(v["agent_id"]) + "/daemons/stats", nil, nil
			},
		},
		{
			name:        "agent_group_sync",
			description: "Whether the agent has the current configuration of its groups (GET /agents/{agent_id}/group/is_sync). Wazuh 4.x only.",
			wazuh4Only:  hintRemoved,
			params:      []jsonParam{{name: "agent_id", description: "Agent to read.", required: true}},
			resolve: func(_ context.Context, _ *APIClient, v map[string]string) (string, url.Values, error) {
				return "/agents/" + pathEscape(v["agent_id"]) + "/group/is_sync", nil, nil
			},
		},
		{
			name:        "agents_distinct",
			description: "Distinct values of agent fields with the number of agents for each (GET /agents/stats/distinct), e.g. the agent versions in use.",
			params:      []jsonParam{{name: "fields", description: "Comma separated fields to group by (e.g. version, os.platform).", required: true}},
			resolve: func(_ context.Context, _ *APIClient, v map[string]string) (string, url.Values, error) {
				return "/agents/stats/distinct", values("fields", v["fields"]), nil
			},
			paged: true,
		},
		{
			name:        "agent_upgrade_results",
			description: "Results of the agent upgrade tasks (GET /agents/upgrade_result). Wazuh 4.x only.",
			wazuh4Only:  hintRemoved,
			params:      []jsonParam{{name: "agents_list", description: "Comma separated agent IDs. Omit for every agent."}},
			resolve: func(_ context.Context, _ *APIClient, v map[string]string) (string, url.Values, error) {
				return "/agents/upgrade_result", values("agents_list", v["agents_list"]), nil
			},
		},
		{
			name:        "tasks",
			description: "Status of the manager's tasks, e.g. agent upgrades (GET /tasks/status). Wazuh 4.x only.",
			wazuh4Only:  hintRemoved,
			paged:       true,
			resolve:     fixedPath("/tasks/status"),
		},
		{
			name:        "group_files",
			description: "Files of an agent group (GET /groups/{group_id}/files): agent.conf, merged.mg and the shared files.",
			paged:       true,
			params:      []jsonParam{{name: "group_id", description: "Group to read.", required: true}},
			resolve: func(_ context.Context, _ *APIClient, v map[string]string) (string, url.Values, error) {
				return "/groups/" + pathEscape(v["group_id"]) + "/files", nil, nil
			},
		},

		// --- manager and cluster ---
		{
			name:        "manager_logs",
			description: "Logs of the manager or of a cluster node (GET /manager/logs or /cluster/{node_id}/logs), or their summary by tag (view = summary).",
			paged:       true,
			params:      []jsonParam{nodeParam, {name: "view", description: "logs (default) or summary.", oneOf: []string{"logs", "summary"}}},
			resolve: func(ctx context.Context, c *APIClient, v map[string]string) (string, url.Values, error) {
				suffix := "logs"
				if v["view"] == "summary" {
					suffix = "logs/summary"
				}
				p, err := managerPath(ctx, c, v["node_id"], suffix)
				return p, nil, err
			},
		},
		{
			name:        "manager_stats",
			description: "Statistics of the manager or of a cluster node (GET /manager/stats[/hourly|weekly|analysisd|remoted] or /cluster/{node_id}/stats/...). Wazuh 4.x only; on 5.0 use wazuh_manager_daemon_stats.",
			wazuh4Only:  "Use wazuh_manager_daemon_stats.",
			params:      []jsonParam{nodeParam, {name: "type", description: "Statistics to read (total by default).", oneOf: []string{"total", "hourly", "weekly", "analysisd", "remoted"}}},
			resolve: func(ctx context.Context, c *APIClient, v map[string]string) (string, url.Values, error) {
				suffix := "stats"
				if t := v["type"]; t != "" && t != "total" {
					suffix += "/" + t
				}
				p, err := managerPath(ctx, c, v["node_id"], suffix)
				return p, nil, err
			},
		},
		{
			name:        "manager_daemon_stats",
			description: "Statistics of the daemons of the manager or of a cluster node (GET /manager/daemons/stats or /cluster/{node_id}/daemons/stats).",
			params:      []jsonParam{nodeParam},
			resolve: func(ctx context.Context, c *APIClient, v map[string]string) (string, url.Values, error) {
				p, err := managerPath(ctx, c, v["node_id"], "daemons/stats")
				return p, nil, err
			},
		},
		{
			name: "manager_component_configuration",
			description: "Active configuration of a component of the manager or of a cluster node (GET /manager/configuration/{component}/{configuration} " +
				"or /cluster/{node_id}/configuration/{component}/{configuration}).",
			params: []jsonParam{
				nodeParam,
				{name: "component", description: "Component (e.g. analysis, auth, com, request, wmodules).", required: true},
				{name: "configuration", description: "Configuration of the component (e.g. global, rules, auth, remote, wmodules).", required: true},
			},
			resolve: func(ctx context.Context, c *APIClient, v map[string]string) (string, url.Values, error) {
				p, err := managerPath(ctx, c, v["node_id"], "configuration/"+pathEscape(v["component"])+"/"+pathEscape(v["configuration"]))
				return p, nil, err
			},
		},
		{
			name:        "api_configuration",
			description: "Configuration of the Wazuh API (GET /cluster/api/config, or GET /manager/api/config on a 4.x manager without cluster).",
			resolve: func(ctx context.Context, c *APIClient, _ map[string]string) (string, url.Values, error) {
				major, err := c.majorVersion(ctx)
				if err != nil {
					return "", nil, err
				}
				if major < 5 {
					running, err := clusterRunning(ctx, c)
					if err != nil {
						return "", nil, err
					}
					if !running {
						return "/manager/api/config", nil, nil
					}
				}
				return "/cluster/api/config", nil, nil
			},
		},
		{
			name:        "cluster_ruleset_sync",
			description: "Whether the ruleset of every cluster node is synchronized with the master (GET /cluster/ruleset/synchronization). Wazuh 4.x only.",
			wazuh4Only:  hintRuleset,
			resolve:     fixedPath("/cluster/ruleset/synchronization"),
		},
		{
			name:        "node_remoted_tls",
			description: "TLS status of the HTTPS agent listener of a cluster node (GET /cluster/{node_id}/daemons/remoted/tls, Wazuh 5.0).",
			wazuh5Only:  true,
			params:      []jsonParam{nodeParam},
			resolve: func(ctx context.Context, c *APIClient, v map[string]string) (string, url.Values, error) {
				node := v["node_id"]
				if node == "" {
					var err error
					if node, err = localNode(ctx, c); err != nil {
						return "", nil, err
					}
				}
				return "/cluster/" + pathEscape(node) + "/daemons/remoted/tls", nil, nil
			},
		},

		// --- ruleset (4.x) ---
		{
			name:        "ruleset_files",
			description: "Files of the ruleset (GET /rules/files, /decoders/files or /lists/files). Wazuh 4.x only.",
			wazuh4Only:  hintRuleset,
			paged:       true,
			params:      []jsonParam{{name: "kind", description: "Ruleset part.", required: true, oneOf: []string{"rules", "decoders", "lists"}}},
			resolve: func(_ context.Context, _ *APIClient, v map[string]string) (string, url.Values, error) {
				return "/" + v["kind"] + "/files", nil, nil
			},
		},
		{
			name:        "rule_groups",
			description: "Groups of the rules (GET /rules/groups). Wazuh 4.x only.",
			wazuh4Only:  hintRuleset,
			paged:       true,
			resolve:     fixedPath("/rules/groups"),
		},
		{
			name:        "rule_requirements",
			description: "Requirements of a compliance standard the rules map to (GET /rules/requirement/{requirement}). Wazuh 4.x only.",
			wazuh4Only:  hintRuleset,
			paged:       true,
			params:      []jsonParam{{name: "requirement", description: "Standard.", required: true, oneOf: []string{"pci_dss", "gdpr", "hipaa", "nist-800-53", "gpg13", "tsc", "mitre"}}},
			resolve: func(_ context.Context, _ *APIClient, v map[string]string) (string, url.Values, error) {
				return "/rules/requirement/" + v["requirement"], nil, nil
			},
		},
		{
			name:        "decoder_parents",
			description: "Parent decoders (GET /decoders/parents). Wazuh 4.x only.",
			wazuh4Only:  hintRuleset,
			paged:       true,
			resolve:     fixedPath("/decoders/parents"),
		},

		// --- MITRE ATT&CK and RBAC catalog ---
		{
			name:        "mitre",
			description: "MITRE ATT&CK database of the manager (GET /mitre/{type}).",
			paged:       true,
			params:      []jsonParam{{name: "type", description: "Part of the database.", required: true, oneOf: mitre}},
			resolve: func(_ context.Context, _ *APIClient, v map[string]string) (string, url.Values, error) {
				return "/mitre/" + v["type"], nil, nil
			},
		},
		{
			name:        "security_actions",
			description: "RBAC actions of the Wazuh API, with the resources and endpoints each covers (GET /security/actions), to write policies.",
			resolve:     fixedPath("/security/actions"),
		},
		{
			name:        "security_resources",
			description: "RBAC resources of the Wazuh API (GET /security/resources), to write policies.",
			resolve:     fixedPath("/security/resources"),
		},
	}
	sort.Slice(defs, func(i, j int) bool { return defs[i].name < defs[j].name })
	out := make([]func() datasource.DataSource, 0, len(defs))
	for _, d := range defs {
		out = append(out, func() datasource.DataSource { c := *d; return &c })
	}
	return out
}

// clusterRunning reports whether the cluster of a 4.x manager is running.
func clusterRunning(ctx context.Context, c *APIClient) (bool, error) {
	var out struct {
		Data struct {
			Running string `json:"running"`
		} `json:"data"`
	}
	if err := doJSON(ctx, c, http.MethodGet, "/cluster/status", nil, nil, &out); err != nil {
		return false, err
	}
	return out.Data.Running == "yes", nil
}
