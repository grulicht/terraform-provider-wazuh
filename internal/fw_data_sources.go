package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// The data sources. Each is a dataSource[T]: a schema and a read function
// that fills the model T.

type dataSource[T any] struct {
	name        string
	description string
	attributes  map[string]schema.Attribute
	validators  []datasource.ConfigValidator
	wazuh4Only  string
	wazuh5Only  bool
	read        func(ctx context.Context, c *APIClient, m *T, diags *diag.Diagnostics)
	client      *APIClient
}

var (
	_ datasource.DataSourceWithConfigure        = (*dataSource[struct{}])(nil)
	_ datasource.DataSourceWithConfigValidators = (*dataSource[struct{}])(nil)
)

func (d *dataSource[T]) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + d.name
}

func (d *dataSource[T]) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{Description: d.description, Attributes: d.attributes}
}

func (d *dataSource[T]) ConfigValidators(context.Context) []datasource.ConfigValidator {
	return d.validators
}

func (d *dataSource[T]) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (d *dataSource[T]) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m T
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	typeName := "data.wazuh_" + d.name
	if d.wazuh4Only != "" && !requireWazuh4(ctx, d.client, typeName, d.wazuh4Only, &resp.Diagnostics) {
		return
	}
	if d.wazuh5Only && !requireWazuh5(ctx, d.client, typeName, &resp.Diagnostics) {
		return
	}
	d.read(ctx, d.client, &m, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// --- schema helpers ----------------------------------------------------------

func dsComputed(description string) schema.StringAttribute {
	return schema.StringAttribute{Computed: true, Description: description}
}

func dsOptional(description string) schema.StringAttribute {
	return schema.StringAttribute{Optional: true, Description: description}
}

func dsOptionalComputed(description string) schema.StringAttribute {
	return schema.StringAttribute{Optional: true, Computed: true, Description: description}
}

func dsInt(description string) schema.Int64Attribute {
	return schema.Int64Attribute{Computed: true, Description: description}
}

func dsStrings(description string) schema.ListAttribute {
	return schema.ListAttribute{Computed: true, ElementType: types.StringType, Description: description}
}

func dsInts(description string) schema.ListAttribute {
	return schema.ListAttribute{Computed: true, ElementType: types.Int64Type, Description: description}
}

// dsList is a computed list of objects. Protocol 5 has no nested
// attributes, so the fields are an object type and their descriptions go
// into the description of the list.
func dsList(description string, attrs map[string]schema.Attribute) schema.ListAttribute {
	attrTypes := map[string]attr.Type{}
	names := make([]string, 0, len(attrs))
	for name, a := range attrs {
		attrTypes[name] = a.GetType()
		names = append(names, name)
	}
	sort.Strings(names)
	fields := make([]string, 0, len(names))
	for _, name := range names {
		fields = append(fields, fmt.Sprintf("`%s` (%s)", name, strings.TrimSuffix(attrs[name].GetDescription(), ".")))
	}
	return schema.ListAttribute{
		Computed:    true,
		ElementType: types.ObjectType{AttrTypes: attrTypes},
		Description: description + " Each item has " + strings.Join(fields, ", ") + ".",
	}
}

func filterQuery(pairs map[string]types.String) url.Values {
	q := url.Values{}
	for k, v := range pairs {
		if s := v.ValueString(); s != "" {
			q.Set(k, s)
		}
	}
	return q
}

// --- data.wazuh_api_info -----------------------------------------------------

type apiInfoModel struct {
	ID         types.String `tfsdk:"id"`
	APIVersion types.String `tfsdk:"api_version"`
	Major      types.Int64  `tfsdk:"major_version"`
	Title      types.String `tfsdk:"title"`
	Revision   types.String `tfsdk:"revision"`
	Hostname   types.String `tfsdk:"hostname"`
	Timestamp  types.String `tfsdk:"timestamp"`
}

func newAPIInfoDataSource() datasource.DataSource {
	return &dataSource[apiInfoModel]{
		name:        "api_info",
		description: "Information about the Wazuh server API (GET /): its version (e.g. to choose resources by Wazuh version), revision and host.",
		attributes: map[string]schema.Attribute{
			"id":            dsComputed("Host name of the API server."),
			"api_version":   dsComputed("Wazuh version of the API (e.g. \"4.14.11\" or \"5.0.0\")."),
			"major_version": dsInt("Major Wazuh version (4 or 5)."),
			"title":         dsComputed("Title of the API."),
			"revision":      dsComputed("Revision of the release."),
			"hostname":      dsComputed("Host name of the API server."),
			"timestamp":     dsComputed("Time of the server when it answered."),
		},
		read: func(ctx context.Context, c *APIClient, m *apiInfoModel, diags *diag.Diagnostics) {
			var out struct {
				Data struct {
					Title      string `json:"title"`
					APIVersion string `json:"api_version"`
					Revision   any    `json:"revision"`
					Hostname   string `json:"hostname"`
					Timestamp  string `json:"timestamp"`
				} `json:"data"`
			}
			if err := doJSON(ctx, c, http.MethodGet, "/", nil, nil, &out); err != nil {
				diags.AddError("Unable to read the API information", err.Error())
				return
			}
			major, err := c.majorVersion(ctx)
			if err != nil {
				diags.AddError("Unable to read the Wazuh version", err.Error())
				return
			}
			m.ID = types.StringValue(out.Data.Hostname)
			m.APIVersion = types.StringValue(strings.TrimPrefix(out.Data.APIVersion, "v"))
			m.Major = types.Int64Value(int64(major))
			m.Title = types.StringValue(out.Data.Title)
			m.Revision = types.StringValue(fmt.Sprint(out.Data.Revision))
			m.Hostname = types.StringValue(out.Data.Hostname)
			m.Timestamp = types.StringValue(out.Data.Timestamp)
		},
	}
}

// --- data.wazuh_agent / data.wazuh_agents -----------------------------------

type agentItemModel struct {
	ID            types.String `tfsdk:"id"`
	Name          types.String `tfsdk:"name"`
	IP            types.String `tfsdk:"ip"`
	RegisterIP    types.String `tfsdk:"register_ip"`
	Status        types.String `tfsdk:"status"`
	Version       types.String `tfsdk:"version"`
	Groups        types.List   `tfsdk:"groups"`
	OSName        types.String `tfsdk:"os_name"`
	OSPlatform    types.String `tfsdk:"os_platform"`
	OSVersion     types.String `tfsdk:"os_version"`
	OSArch        types.String `tfsdk:"os_arch"`
	Manager       types.String `tfsdk:"manager"`
	NodeName      types.String `tfsdk:"node_name"`
	DateAdd       types.String `tfsdk:"date_add"`
	LastKeepAlive types.String `tfsdk:"last_keep_alive"`
}

func agentItemAttributes(id schema.StringAttribute, name schema.StringAttribute) map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"id":              id,
		"name":            name,
		"ip":              dsComputed("IP the agent last connected from."),
		"register_ip":     dsComputed("IP, network or \"any\" the agent was registered with."),
		"status":          dsComputed("Connection status (active, pending, never_connected, disconnected)."),
		"version":         dsComputed("Wazuh version of the agent."),
		"groups":          dsStrings("Groups of the agent."),
		"os_name":         dsComputed("Operating system name."),
		"os_platform":     dsComputed("Operating system platform (e.g. ubuntu, windows)."),
		"os_version":      dsComputed("Operating system version."),
		"os_arch":         dsComputed("Architecture."),
		"manager":         dsComputed("Manager the agent reports to (Wazuh 4.x)."),
		"node_name":       dsComputed("Cluster node the agent is connected to (Wazuh 4.x)."),
		"date_add":        dsComputed("Time the agent was registered."),
		"last_keep_alive": dsComputed("Time of the agent's last keep alive."),
	}
}

func agentItem(a *wazuhAgent) agentItemModel {
	if a.Group == nil {
		a.Group = []string{}
	}
	return agentItemModel{
		ID: types.StringValue(a.ID), Name: types.StringValue(a.Name), IP: types.StringValue(a.IP),
		RegisterIP: types.StringValue(a.RegisterIP), Status: types.StringValue(a.Status), Version: types.StringValue(a.Version),
		Groups: stringListValue(a.Group), OSName: types.StringValue(a.OS.Name), OSPlatform: types.StringValue(a.OS.Platform),
		OSVersion: types.StringValue(a.OS.Version), OSArch: types.StringValue(a.OS.Arch), Manager: types.StringValue(a.Manager),
		NodeName: types.StringValue(a.NodeName), DateAdd: types.StringValue(a.DateAdd), LastKeepAlive: types.StringValue(a.LastKeepAlive),
	}
}

func newAgentDataSource() datasource.DataSource {
	return &dataSource[agentItemModel]{
		name:        "agent",
		description: "Looks an agent up by ID or by name (GET /agents).",
		attributes: agentItemAttributes(
			dsOptionalComputed("ID of the agent. Set id or name."),
			dsOptionalComputed("Name of the agent. Set id or name."),
		),
		validators: []datasource.ConfigValidator{
			datasourcevalidator.ExactlyOneOf(path.MatchRoot("id"), path.MatchRoot("name")),
		},
		read: func(ctx context.Context, c *APIClient, m *agentItemModel, diags *diag.Diagnostics) {
			q := values("agents_list", m.ID.ValueString(), "name", m.Name.ValueString())
			agents, err := listAll[wazuhAgent](ctx, c, "/agents", q)
			if err != nil && !isAPINotFound(err) {
				diags.AddError("Unable to read the agent", err.Error())
				return
			}
			if len(agents) != 1 {
				diags.AddError("Agent not found", fmt.Sprintf("Expected one agent with id %q / name %q, found %d.", m.ID.ValueString(), m.Name.ValueString(), len(agents)))
				return
			}
			*m = agentItem(&agents[0])
		},
	}
}

type agentsModel struct {
	ID         types.String     `tfsdk:"id"`
	Status     types.String     `tfsdk:"status"`
	Group      types.String     `tfsdk:"group"`
	Name       types.String     `tfsdk:"name"`
	OSPlatform types.String     `tfsdk:"os_platform"`
	Version    types.String     `tfsdk:"version"`
	Search     types.String     `tfsdk:"search"`
	Query      types.String     `tfsdk:"q"`
	Outdated   types.Bool       `tfsdk:"outdated"`
	NoGroup    types.Bool       `tfsdk:"no_group"`
	IDs        types.List       `tfsdk:"ids"`
	Agents     []agentItemModel `tfsdk:"agents"`
}

func newAgentsDataSource() datasource.DataSource {
	return &dataSource[agentsModel]{
		name:        "agents",
		description: "Lists agents (GET /agents), optionally filtered. The manager itself is agent 000.",
		attributes: map[string]schema.Attribute{
			"id":          dsComputed("Always \"agents\"."),
			"status":      dsOptional("Only agents with this status: active, pending, never_connected or disconnected (comma separated for several)."),
			"group":       dsOptional("Only agents of this group."),
			"name":        dsOptional("Only agents with this name."),
			"os_platform": dsOptional("Only agents on this platform (e.g. ubuntu, windows)."),
			"version":     dsOptional("Only agents of this version (e.g. \"Wazuh v4.14.1\")."),
			"search":      dsOptional("Only agents with a field containing this text."),
			"q":           dsOptional("Wazuh query language filter (e.g. \"os.platform=ubuntu;status=active\")."),
			"outdated":    schema.BoolAttribute{Optional: true, Description: "Only agents older than the manager (GET /agents/outdated)."},
			"no_group":    schema.BoolAttribute{Optional: true, Description: "Only agents without a group (GET /agents/no_group)."},
			"ids":         dsStrings("IDs of the agents found."),
			"agents":      dsList("Agents found.", agentItemAttributes(dsComputed("ID of the agent."), dsComputed("Name of the agent."))),
		},
		read: func(ctx context.Context, c *APIClient, m *agentsModel, diags *diag.Diagnostics) {
			q := filterQuery(map[string]types.String{
				"status": m.Status, "group": m.Group, "name": m.Name, "os.platform": m.OSPlatform,
				"version": m.Version, "search": m.Search, "q": m.Query,
			})
			endpoint := "/agents"
			switch {
			case m.Outdated.ValueBool() && m.NoGroup.ValueBool():
				diags.AddError("Conflicting filters", "Set outdated or no_group, not both.")
				return
			case m.Outdated.ValueBool():
				endpoint = "/agents/outdated"
			case m.NoGroup.ValueBool():
				endpoint = "/agents/no_group"
			}
			agents, err := listAll[wazuhAgent](ctx, c, endpoint, q)
			if err != nil && !isAPINotFound(err) {
				diags.AddError("Unable to list the agents", err.Error())
				return
			}
			ids := make([]string, 0, len(agents))
			m.Agents = make([]agentItemModel, 0, len(agents))
			for i := range agents {
				ids = append(ids, agents[i].ID)
				m.Agents = append(m.Agents, agentItem(&agents[i]))
			}
			m.ID = types.StringValue("agents")
			m.IDs = stringListValue(ids)
		},
	}
}

// --- data.wazuh_agent_key ----------------------------------------------------

type agentKeyModel struct {
	ID      types.String `tfsdk:"id"`
	AgentID types.String `tfsdk:"agent_id"`
	Key     types.String `tfsdk:"key"`
}

func newAgentKeyDataSource() datasource.DataSource {
	return &dataSource[agentKeyModel]{
		name: "agent_key",
		description: "Reads the key of an agent (GET /agents/{agent_id}/key), e.g. to register it with manage_agents. Wazuh 5.0 allows " +
			"it to administrators only (agent:read_secrets).",
		attributes: map[string]schema.Attribute{
			"id":       dsComputed("Agent ID."),
			"agent_id": schema.StringAttribute{Required: true, Description: "ID of the agent."},
			"key":      schema.StringAttribute{Computed: true, Sensitive: true, Description: "Key of the agent."},
		},
		read: func(ctx context.Context, c *APIClient, m *agentKeyModel, diags *diag.Diagnostics) {
			key, err := readAgentKey(ctx, c, m.AgentID.ValueString())
			if err != nil {
				diags.AddError("Unable to read the key of agent "+m.AgentID.ValueString(), err.Error())
				return
			}
			m.ID = m.AgentID
			m.Key = types.StringValue(key)
		},
	}
}

// --- data.wazuh_groups / data.wazuh_group_configuration ----------------------

type groupItemModel struct {
	Name      types.String `tfsdk:"name"`
	Count     types.Int64  `tfsdk:"count"`
	ConfigSum types.String `tfsdk:"config_sum"`
	MergedSum types.String `tfsdk:"merged_sum"`
}

type groupsModel struct {
	ID     types.String     `tfsdk:"id"`
	Search types.String     `tfsdk:"search"`
	Names  types.List       `tfsdk:"names"`
	Groups []groupItemModel `tfsdk:"groups"`
}

func newGroupsDataSource() datasource.DataSource {
	return &dataSource[groupsModel]{
		name:        "groups",
		description: "Lists the agent groups (GET /groups).",
		attributes: map[string]schema.Attribute{
			"id":     dsComputed("Always \"groups\"."),
			"search": dsOptional("Only groups whose name contains this text."),
			"names":  dsStrings("Names of the groups found."),
			"groups": dsList("Groups found.", map[string]schema.Attribute{
				"name":       dsComputed("Name of the group."),
				"count":      dsInt("Number of agents in the group."),
				"config_sum": dsComputed("Checksum of the group's agent.conf."),
				"merged_sum": dsComputed("Checksum of the merged configuration of the group."),
			}),
		},
		read: func(ctx context.Context, c *APIClient, m *groupsModel, diags *diag.Diagnostics) {
			items, err := listAll[struct {
				Name      string `json:"name"`
				Count     int64  `json:"count"`
				ConfigSum string `json:"configSum"`
				MergedSum string `json:"mergedSum"`
			}](ctx, c, "/groups", filterQuery(map[string]types.String{"search": m.Search}))
			if err != nil {
				diags.AddError("Unable to list the groups", err.Error())
				return
			}
			names := make([]string, 0, len(items))
			m.Groups = make([]groupItemModel, 0, len(items))
			for _, g := range items {
				names = append(names, g.Name)
				m.Groups = append(m.Groups, groupItemModel{
					Name: types.StringValue(g.Name), Count: types.Int64Value(g.Count),
					ConfigSum: types.StringValue(g.ConfigSum), MergedSum: types.StringValue(g.MergedSum),
				})
			}
			m.ID = types.StringValue("groups")
			m.Names = stringListValue(names)
		},
	}
}

type groupConfigurationDSModel struct {
	ID               types.String `tfsdk:"id"`
	GroupID          types.String `tfsdk:"group_id"`
	ConfigurationXML types.String `tfsdk:"configuration_xml"`
	Agents           types.List   `tfsdk:"agents"`
}

func newGroupConfigurationDataSource() datasource.DataSource {
	return &dataSource[groupConfigurationDSModel]{
		name:        "group_configuration",
		description: "Reads the agent.conf of a group (GET /groups/{group_id}/files/agent.conf) and the IDs of its agents.",
		attributes: map[string]schema.Attribute{
			"id":                dsComputed("Name of the group."),
			"group_id":          schema.StringAttribute{Required: true, Description: "Name of the group."},
			"configuration_xml": dsComputed("Content of the group's agent.conf."),
			"agents":            dsStrings("IDs of the agents of the group."),
		},
		read: func(ctx context.Context, c *APIClient, m *groupConfigurationDSModel, diags *diag.Diagnostics) {
			group := m.GroupID.ValueString()
			body, err := doRequest(ctx, c, http.MethodGet, "/groups/"+pathEscape(group)+"/files/agent.conf", values("raw", "true"), "", nil)
			if err == nil {
				err = envelopeError(body)
			}
			if err != nil {
				diags.AddError("Unable to read the configuration of group "+group, err.Error())
				return
			}
			agents, err := listAll[wazuhAgent](ctx, c, "/groups/"+pathEscape(group)+"/agents", values("select", "id"))
			if err != nil {
				diags.AddError("Unable to list the agents of group "+group, err.Error())
				return
			}
			ids := make([]string, 0, len(agents))
			for _, a := range agents {
				ids = append(ids, a.ID)
			}
			m.ID = m.GroupID
			m.ConfigurationXML = types.StringValue(string(body))
			m.Agents = stringListValue(ids)
		},
	}
}

// --- data.wazuh_users / roles / policies / security_rules -------------------

type securityItemModel struct {
	ID         types.String `tfsdk:"id"`
	Name       types.String `tfsdk:"name"`
	AllowRunAs types.Bool   `tfsdk:"allow_run_as"`
	Document   types.String `tfsdk:"document"`
	Roles      types.List   `tfsdk:"roles"`
	Policies   types.List   `tfsdk:"policies"`
	Rules      types.List   `tfsdk:"rules"`
	Users      types.List   `tfsdk:"users"`
}

type securityListModel struct {
	ID     types.String        `tfsdk:"id"`
	Search types.String        `tfsdk:"search"`
	Items  []securityItemModel `tfsdk:"items"`
}

type securityLookupModel struct {
	ID       types.String `tfsdk:"id"`
	Name     types.String `tfsdk:"name"`
	Document types.String `tfsdk:"document"`
	Roles    types.List   `tfsdk:"roles"`
	Policies types.List   `tfsdk:"policies"`
	Rules    types.List   `tfsdk:"rules"`
	Users    types.List   `tfsdk:"users"`
}

func securityItem(it *wazuhSecurityItem) securityItemModel {
	name := it.Name
	if name == "" {
		name = it.Username
	}
	doc := ""
	for _, raw := range []json.RawMessage{it.Policy, it.Rule} {
		if len(raw) > 0 && string(raw) != "null" {
			if n, err := normalizeJSON(string(raw)); err == nil {
				doc = n
			}
		}
	}
	return securityItemModel{
		ID: types.StringValue(it.ID.String()), Name: types.StringValue(name), AllowRunAs: types.BoolValue(it.AllowRunAs),
		Document: types.StringValue(doc), Roles: int64ListValue(it.Roles), Policies: int64ListValue(it.Policies),
		Rules: int64ListValue(it.Rules), Users: int64ListValue(it.Users),
	}
}

func securityItemAttributes(nameAttr schema.StringAttribute) map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"id":           dsComputed("Numeric ID."),
		"name":         nameAttr,
		"allow_run_as": schema.BoolAttribute{Computed: true, Description: "Whether the user may log in with an authorization context (users only)."},
		"document":     dsComputed("Policy or rule document as JSON (policies and security rules only)."),
		"roles":        dsInts("IDs of the linked roles (users, policies and rules)."),
		"policies":     dsInts("IDs of the linked policies (roles only)."),
		"rules":        dsInts("IDs of the linked security rules (roles only)."),
		"users":        dsInts("IDs of the linked users (roles only)."),
	}
}

func newSecurityListDataSource(name, collection, what string) datasource.DataSource {
	return &dataSource[securityListModel]{
		name:        name,
		description: fmt.Sprintf("Lists the RBAC %s of the Wazuh API (GET /security/%s), the built-in ones included.", what, collection),
		attributes: map[string]schema.Attribute{
			"id":     dsComputed("Always \"" + collection + "\"."),
			"search": dsOptional("Only " + what + " with a field containing this text."),
			"items":  dsList(strings.ToUpper(what[:1])+what[1:]+" found.", securityItemAttributes(dsComputed("Name (username of a user)."))),
		},
		read: func(ctx context.Context, c *APIClient, m *securityListModel, diags *diag.Diagnostics) {
			items, err := listAll[wazuhSecurityItem](ctx, c, "/security/"+collection, filterQuery(map[string]types.String{"search": m.Search}))
			if err != nil {
				diags.AddError("Unable to list the "+what, err.Error())
				return
			}
			m.Items = make([]securityItemModel, 0, len(items))
			for i := range items {
				m.Items = append(m.Items, securityItem(&items[i]))
			}
			m.ID = types.StringValue(collection)
		},
	}
}

// newSecurityLookupDataSource finds one role, policy or user by name, e.g.
// the ID of the built-in role "administrator".
func newSecurityLookupDataSource(name, collection, what string) datasource.DataSource {
	attrs := securityItemAttributes(schema.StringAttribute{Required: true, Description: "Name of the " + what + " (username of a user)."})
	delete(attrs, "allow_run_as")
	return &dataSource[securityLookupModel]{
		name:        name,
		description: fmt.Sprintf("Looks an RBAC %s up by name (GET /security/%s), e.g. to use a built-in one.", what, collection),
		attributes:  attrs,
		read: func(ctx context.Context, c *APIClient, m *securityLookupModel, diags *diag.Diagnostics) {
			id, err := findSecurityID(ctx, c, collection, m.Name.ValueString())
			if err != nil {
				diags.AddError(fmt.Sprintf("Unable to find %s %q", what, m.Name.ValueString()), strings.Replace(err.Error(), " after creating it", "", 1))
				return
			}
			idParam := map[string]string{"roles": "role_ids", "policies": "policy_ids", "rules": "rule_ids", "users": "user_ids"}[collection]
			item, err := readSecurityItem(ctx, c, collection, idParam, id)
			if err != nil || item == nil {
				diags.AddError(fmt.Sprintf("Unable to read %s %s", what, id), errText(err, "it is missing"))
				return
			}
			s := securityItem(item)
			*m = securityLookupModel{ID: s.ID, Name: m.Name, Document: s.Document, Roles: s.Roles, Policies: s.Policies, Rules: s.Rules, Users: s.Users}
		},
	}
}

// --- data.wazuh_security_config ----------------------------------------------

func newSecurityConfigDataSource() datasource.DataSource {
	return &dataSource[securityConfigModel]{
		name:        "security_config",
		description: "Reads the security configuration of the Wazuh API (GET /security/config).",
		attributes: map[string]schema.Attribute{
			"id":                     dsComputed("Always \"security_config\"."),
			"auth_token_exp_timeout": dsInt("Lifetime of the API tokens in seconds."),
			"rbac_mode":              dsComputed("RBAC mode (white or black)."),
		},
		read: func(ctx context.Context, c *APIClient, m *securityConfigModel, diags *diag.Diagnostics) {
			(&securityConfigResource{client: c}).read(ctx, m, diags)
			m.ID = types.StringValue(securityConfigID)
		},
	}
}

// --- data.wazuh_cluster_nodes ------------------------------------------------

type clusterNodeModel struct {
	Name    types.String `tfsdk:"name"`
	Type    types.String `tfsdk:"type"`
	Version types.String `tfsdk:"version"`
	IP      types.String `tfsdk:"ip"`
}

type clusterNodesModel struct {
	ID    types.String       `tfsdk:"id"`
	Names types.List         `tfsdk:"names"`
	Nodes []clusterNodeModel `tfsdk:"nodes"`
}

func newClusterNodesDataSource() datasource.DataSource {
	return &dataSource[clusterNodesModel]{
		name: "cluster_nodes",
		description: "Lists the nodes of the Wazuh cluster (GET /cluster/nodes). On Wazuh 4.x the cluster must be enabled; every 5.0 " +
			"server is a cluster node.",
		attributes: map[string]schema.Attribute{
			"id":    dsComputed("Always \"cluster_nodes\"."),
			"names": dsStrings("Names of the nodes."),
			"nodes": dsList("Nodes of the cluster.", map[string]schema.Attribute{
				"name":    dsComputed("Name of the node."),
				"type":    dsComputed("Type of the node (master or worker)."),
				"version": dsComputed("Wazuh version of the node."),
				"ip":      dsComputed("IP of the node."),
			}),
		},
		read: func(ctx context.Context, c *APIClient, m *clusterNodesModel, diags *diag.Diagnostics) {
			nodes, err := listAll[struct {
				Name    string `json:"name"`
				Type    string `json:"type"`
				Version string `json:"version"`
				IP      string `json:"ip"`
			}](ctx, c, "/cluster/nodes", nil)
			if err != nil {
				diags.AddError("Unable to list the cluster nodes", err.Error())
				return
			}
			names := make([]string, 0, len(nodes))
			m.Nodes = make([]clusterNodeModel, 0, len(nodes))
			for _, n := range nodes {
				names = append(names, n.Name)
				m.Nodes = append(m.Nodes, clusterNodeModel{Name: types.StringValue(n.Name), Type: types.StringValue(n.Type), Version: types.StringValue(n.Version), IP: types.StringValue(n.IP)})
			}
			m.ID = types.StringValue("cluster_nodes")
			m.Names = stringListValue(names)
		},
	}
}

// --- data.wazuh_config_validation --------------------------------------------

type validationItemModel struct {
	Name    types.String `tfsdk:"name"`
	Status  types.String `tfsdk:"status"`
	Details types.String `tfsdk:"details"`
}

type configValidationModel struct {
	ID    types.String          `tfsdk:"id"`
	Valid types.Bool            `tfsdk:"valid"`
	Nodes []validationItemModel `tfsdk:"nodes"`
}

func newConfigValidationDataSource() datasource.DataSource {
	return &dataSource[configValidationModel]{
		name: "config_validation",
		description: "Validates the configuration of the manager or of every cluster node (GET /cluster/configuration/validation, or " +
			"GET /manager/configuration/validation on a standalone 4.x manager), e.g. in a check block or a precondition before a restart.",
		attributes: map[string]schema.Attribute{
			"id":    dsComputed("Always \"config_validation\"."),
			"valid": schema.BoolAttribute{Computed: true, Description: "Whether every configuration is valid."},
			"nodes": dsList("Result per node (or for the manager).", map[string]schema.Attribute{
				"name":    dsComputed("Name of the node or manager."),
				"status":  dsComputed("\"OK\" or \"KO\"."),
				"details": dsComputed("What is wrong, when the status is KO."),
			}),
		},
		read: func(ctx context.Context, c *APIClient, m *configValidationModel, diags *diag.Diagnostics) {
			type item struct {
				Name    string `json:"name"`
				Status  string `json:"status"`
				Details any    `json:"details"`
			}
			out, err := doWazuh[item](ctx, c, http.MethodGet, "/cluster/configuration/validation", nil, nil)
			if err == nil && clusterNotRunning(out.Data.FailedItems) {
				err = fmt.Errorf("the cluster is not running")
			}
			if err != nil {
				major, verr := c.majorVersion(ctx)
				if verr != nil || major >= 5 {
					diags.AddError("Unable to validate the configuration", err.Error())
					return
				}
				// A 4.x manager without cluster.
				if out, err = doWazuh[item](ctx, c, http.MethodGet, "/manager/configuration/validation", nil, nil); err != nil {
					diags.AddError("Unable to validate the configuration", err.Error())
					return
				}
			}
			m.Valid = types.BoolValue(out.Error == 0)
			m.Nodes = []validationItemModel{}
			for _, it := range out.Data.AffectedItems {
				m.Nodes = append(m.Nodes, validationItemModel{Name: types.StringValue(it.Name), Status: types.StringValue(it.Status), Details: types.StringValue("")})
				if !strings.EqualFold(it.Status, "OK") {
					m.Valid = types.BoolValue(false)
				}
			}
			for _, f := range out.Data.FailedItems {
				for _, id := range f.ID {
					m.Nodes = append(m.Nodes, validationItemModel{Name: types.StringValue(fmt.Sprint(id)), Status: types.StringValue("KO"), Details: types.StringValue(f.Error.Message)})
				}
				m.Valid = types.BoolValue(false)
			}
			m.ID = types.StringValue("config_validation")
		},
	}
}

// clusterNotRunning reports Wazuh error 3013 (a 4.x manager without cluster).
func clusterNotRunning(failed []wazuhFailedItem) bool {
	for _, f := range failed {
		if f.Error.Code == 3013 {
			return true
		}
	}
	return false
}

// --- data.wazuh_rules / decoders / cdb_lists (4.x) ---------------------------

type rulesetItemModel struct {
	ID              types.String `tfsdk:"id"`
	Name            types.String `tfsdk:"name"`
	Level           types.Int64  `tfsdk:"level"`
	Description     types.String `tfsdk:"description"`
	Filename        types.String `tfsdk:"filename"`
	RelativeDirname types.String `tfsdk:"relative_dirname"`
	Status          types.String `tfsdk:"status"`
	Groups          types.List   `tfsdk:"groups"`
}

type rulesetListModel struct {
	ID              types.String       `tfsdk:"id"`
	Filename        types.String       `tfsdk:"filename"`
	RelativeDirname types.String       `tfsdk:"relative_dirname"`
	Search          types.String       `tfsdk:"search"`
	Items           []rulesetItemModel `tfsdk:"items"`
}

type wazuhRulesetItem struct {
	ID              json.Number `json:"id"`
	Name            string      `json:"name"`
	Level           int64       `json:"level"`
	Description     string      `json:"description"`
	Filename        string      `json:"filename"`
	RelativeDirname string      `json:"relative_dirname"`
	Status          string      `json:"status"`
	Groups          []string    `json:"groups"`
}

func newRulesetListDataSource(name, endpoint, what string) datasource.DataSource {
	return &dataSource[rulesetListModel]{
		name: name,
		description: fmt.Sprintf("Lists the %s of the manager (GET /%s). Wazuh 4.x only: Wazuh 5.0 manages the ruleset in the Wazuh indexer.",
			what, endpoint),
		wazuh4Only: hintRuleset,
		attributes: map[string]schema.Attribute{
			"id":               dsComputed("Always \"" + endpoint + "\"."),
			"filename":         dsOptional("Only items of this file."),
			"relative_dirname": dsOptional("Only items of files in this directory (e.g. etc/" + endpoint + ")."),
			"search":           dsOptional("Only items with a field containing this text."),
			"items": dsList(strings.ToUpper(what[:1])+what[1:]+" found.", map[string]schema.Attribute{
				"id":               dsComputed("Rule ID (rules only)."),
				"name":             dsComputed("Name (decoders and CDB lists)."),
				"level":            dsInt("Level (rules only)."),
				"description":      dsComputed("Description (rules only)."),
				"filename":         dsComputed("File the item is defined in."),
				"relative_dirname": dsComputed("Directory of the file."),
				"status":           dsComputed("enabled or disabled (rules and decoders)."),
				"groups":           dsStrings("Groups of the rule."),
			}),
		},
		read: func(ctx context.Context, c *APIClient, m *rulesetListModel, diags *diag.Diagnostics) {
			q := filterQuery(map[string]types.String{"filename": m.Filename, "relative_dirname": m.RelativeDirname, "search": m.Search})
			items, err := listAll[wazuhRulesetItem](ctx, c, "/"+endpoint, q)
			if err != nil {
				diags.AddError("Unable to list the "+what, err.Error())
				return
			}
			m.Items = make([]rulesetItemModel, 0, len(items))
			for _, it := range items {
				if it.Groups == nil {
					it.Groups = []string{}
				}
				m.Items = append(m.Items, rulesetItemModel{
					ID: types.StringValue(it.ID.String()), Name: types.StringValue(it.Name), Level: types.Int64Value(it.Level),
					Description: types.StringValue(it.Description), Filename: types.StringValue(it.Filename),
					RelativeDirname: types.StringValue(it.RelativeDirname), Status: types.StringValue(it.Status), Groups: stringListValue(it.Groups),
				})
			}
			m.ID = types.StringValue(endpoint)
		},
	}
}

// --- data.wazuh_enrollment_tokens (5.0) --------------------------------------

type enrollmentTokenItemModel struct {
	ID          types.String `tfsdk:"id"`
	Address     types.String `tfsdk:"address"`
	Expires     types.String `tfsdk:"expires"`
	MaxUses     types.Int64  `tfsdk:"max_uses"`
	Uses        types.Int64  `tfsdk:"uses"`
	Revoked     types.Bool   `tfsdk:"revoked"`
	Description types.String `tfsdk:"description"`
}

type enrollmentTokensModel struct {
	ID     types.String               `tfsdk:"id"`
	Tokens []enrollmentTokenItemModel `tfsdk:"tokens"`
}

func newEnrollmentTokensDataSource() datasource.DataSource {
	return &dataSource[enrollmentTokensModel]{
		name:        "enrollment_tokens",
		description: "Lists the agent enrollment tokens (GET /agents/enrollment-tokens, Wazuh 5.0). The token texts are never returned.",
		wazuh5Only:  true,
		attributes: map[string]schema.Attribute{
			"id": dsComputed("Always \"enrollment_tokens\"."),
			"tokens": dsList("Enrollment tokens.", map[string]schema.Attribute{
				"id":          dsComputed("Token ID."),
				"address":     dsComputed("Address the token names."),
				"expires":     dsComputed("Expiry time."),
				"max_uses":    dsInt("Enrollments allowed (0 = unlimited)."),
				"uses":        dsInt("Enrollments made."),
				"revoked":     schema.BoolAttribute{Computed: true, Description: "Whether the token was revoked."},
				"description": dsComputed("Description of the token."),
			}),
		},
		read: func(ctx context.Context, c *APIClient, m *enrollmentTokensModel, diags *diag.Diagnostics) {
			tokens, err := listAll[wazuhEnrollmentToken](ctx, c, "/agents/enrollment-tokens", nil)
			if err != nil {
				diags.AddError("Unable to list the enrollment tokens", err.Error())
				return
			}
			m.Tokens = make([]enrollmentTokenItemModel, 0, len(tokens))
			for _, t := range tokens {
				m.Tokens = append(m.Tokens, enrollmentTokenItemModel{
					ID: types.StringValue(t.ID), Address: types.StringValue(t.Address), Expires: types.StringValue(t.Expires),
					MaxUses: types.Int64Value(t.MaxUses), Uses: types.Int64Value(t.Uses), Revoked: types.BoolValue(t.Revoked),
					Description: types.StringValue(t.Description),
				})
			}
			m.ID = types.StringValue("enrollment_tokens")
		},
	}
}
