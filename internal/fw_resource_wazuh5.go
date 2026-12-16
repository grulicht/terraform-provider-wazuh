package internal

import (
	"context"
	"net/http"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// The resources of APIs added in Wazuh 5.0.

// --- wazuh_enrollment_token --------------------------------------------------

type enrollmentTokenModel struct {
	ID           types.String `tfsdk:"id"`
	Address      types.String `tfsdk:"address"`
	Port         types.Int64  `tfsdk:"port"`
	Prefix       types.String `tfsdk:"prefix"`
	TTL          types.String `tfsdk:"ttl"`
	MaxUses      types.Int64  `tfsdk:"max_uses"`
	Description  types.String `tfsdk:"description"`
	EmbedCA      types.Bool   `tfsdk:"embed_ca"`
	NoCredential types.Bool   `tfsdk:"no_credential"`
	Token        types.String `tfsdk:"token"`
	Expires      types.String `tfsdk:"expires"`
	PinHex       types.String `tfsdk:"pin_hex"`
	Uses         types.Int64  `tfsdk:"uses"`
}

type wazuhEnrollmentToken struct {
	ID          string `json:"id"`
	Token       string `json:"token"`
	Address     string `json:"address"`
	Expires     string `json:"expires"`
	PinHex      string `json:"pin_hex"`
	MaxUses     int64  `json:"max_uses"`
	Uses        int64  `json:"uses"`
	Revoked     bool   `json:"revoked"`
	Description string `json:"description"`
}

var ttlPattern = regexp.MustCompile(`^[0-9]+[dhms]?$`)

func newEnrollmentTokenResource() resource.Resource {
	replaceString := func(a schema.StringAttribute) schema.StringAttribute {
		a.PlanModifiers = []planmodifier.String{stringplanmodifier.RequiresReplace()}
		return a
	}
	replaceInt := func(a schema.Int64Attribute) schema.Int64Attribute {
		a.PlanModifiers = []planmodifier.Int64{int64planmodifier.RequiresReplace()}
		return a
	}
	address := requiredString("Name or IP the agents connect to. It must be one of the names in the certificate of the HTTPS agent listener (remote.https.certificate).", true)
	address.Validators = []validator.String{stringvalidator.LengthBetween(1, 253)}
	ttl := replaceString(schema.StringAttribute{Optional: true, Description: "Lifetime of the token: seconds, or a number followed by d, h, m or s (e.g. \"12h\"). Wazuh defaults to 30 days."})
	ttl.Validators = []validator.String{stringvalidator.RegexMatches(ttlPattern, "must be seconds or a number followed by d, h, m or s")}
	port := replaceInt(schema.Int64Attribute{Optional: true, Description: "Listener port written into the token, when it differs from the configured one."})
	port.Validators = []validator.Int64{int64validator.Between(1, 65535)}
	maxUses := replaceInt(schema.Int64Attribute{Optional: true, Description: "Number of enrollments the token allows. 0 or unset means unlimited."})
	maxUses.Validators = []validator.Int64{int64validator.AtLeast(0)}

	return &actionResource[enrollmentTokenModel]{spec: actionSpec[enrollmentTokenModel]{
		name: "enrollment_token",
		description: "Mints an agent enrollment token (POST /agents/enrollment-tokens, Wazuh 5.0): a new agent enrolls with it over " +
			"the HTTPS agent API without the shared enrollment password. Destroying the resource revokes the token. Wazuh returns the token " +
			"text once, so an imported token has no token value. A token revoked, expired or used up outside Terraform is minted again.",
		wazuh5Only: true,
		attributes: map[string]schema.Attribute{
			"id":            idAttribute("Token ID."),
			"address":       address,
			"port":          port,
			"prefix":        replaceString(schema.StringAttribute{Optional: true, Description: "URL prefix written into the token, when it differs from the configured one."}),
			"ttl":           ttl,
			"max_uses":      maxUses,
			"description":   replaceString(schema.StringAttribute{Optional: true, Description: "Free text shown when listing the tokens (no line breaks)."}),
			"embed_ca":      optionalBool("Carry the CA certificate in the token instead of its pin (the agent then does not fetch /cacerts).", false, true),
			"no_credential": optionalBool("Mint a token without credential (address and pin only): it points an agent at the manager but cannot authenticate the enrollment.", false, true),
			"token":         schema.StringAttribute{Computed: true, Sensitive: true, Description: "Token text the agent enrolls with.", PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"expires":       stableString("Expiry time of the token (RFC 3339)."),
			"pin_hex":       stableString("SHA-256 pin of the manager CA the token carries. Wazuh returns it at minting only, so an imported token has none."),
			"uses":          computedInt64("Enrollments made with the token so far."),
		},
		importAttr: "id",
		run: func(ctx context.Context, c *APIClient, m *enrollmentTokenModel, diags *diag.Diagnostics) {
			body := map[string]any{"address": m.Address.ValueString(), "embed_ca": m.EmbedCA.ValueBool(), "no_credential": m.NoCredential.ValueBool()}
			for k, v := range map[string]types.String{"prefix": m.Prefix, "ttl": m.TTL, "description": m.Description} {
				if v.ValueString() != "" {
					body[k] = v.ValueString()
				}
			}
			for k, v := range map[string]types.Int64{"port": m.Port, "max_uses": m.MaxUses} {
				if !v.IsNull() && !v.IsUnknown() {
					body[k] = v.ValueInt64()
				}
			}
			var out struct {
				Data wazuhEnrollmentToken `json:"data"`
			}
			if err := doJSON(ctx, c, http.MethodPost, "/agents/enrollment-tokens", nil, body, &out); err != nil {
				diags.AddError("Unable to mint the enrollment token", err.Error())
				return
			}
			m.ID = types.StringValue(out.Data.ID)
			m.Token = types.StringValue(out.Data.Token)
			m.Expires = types.StringValue(out.Data.Expires)
			m.PinHex = types.StringValue(out.Data.PinHex)
			m.Uses = types.Int64Value(0)
		},
		read: func(ctx context.Context, c *APIClient, m *enrollmentTokenModel, gone func(), diags *diag.Diagnostics) {
			tokens, err := listAll[wazuhEnrollmentToken](ctx, c, "/agents/enrollment-tokens", nil)
			if err != nil {
				diags.AddError("Unable to read the enrollment tokens", err.Error())
				return
			}
			for _, t := range tokens {
				if t.ID != m.ID.ValueString() {
					continue
				}
				if t.Revoked || (t.MaxUses > 0 && t.Uses >= t.MaxUses) {
					gone()
					return
				}
				m.Address = types.StringValue(t.Address)
				m.Expires = types.StringValue(t.Expires)
				m.Uses = types.Int64Value(t.Uses)
				if t.Description != "" || !m.Description.IsNull() {
					m.Description = types.StringValue(t.Description)
				}
				if t.MaxUses != 0 || !m.MaxUses.IsNull() {
					m.MaxUses = types.Int64Value(t.MaxUses)
				}
				if m.Token.IsNull() || m.Token.IsUnknown() {
					m.Token = types.StringNull()
				}
				if m.PinHex.IsNull() || m.PinHex.IsUnknown() {
					m.PinHex = stringOrNull(t.PinHex)
				}
				for _, b := range []*types.Bool{&m.EmbedCA, &m.NoCredential} {
					if b.IsNull() {
						*b = types.BoolValue(false)
					}
				}
				return
			}
			gone()
		},
		del: func(ctx context.Context, c *APIClient, m *enrollmentTokenModel, diags *diag.Diagnostics) {
			_, err := doRequest(ctx, c, http.MethodDelete, "/agents/enrollment-tokens/"+pathEscape(m.ID.ValueString()), nil, "", nil)
			if err != nil && !isAPINotFound(err) {
				diags.AddError("Unable to revoke the enrollment token", err.Error())
			}
		},
	}}
}

// --- wazuh_agent_reload ------------------------------------------------------

type agentReloadModel struct {
	actionTriggers
	ID         types.String `tfsdk:"id"`
	AgentsList types.List   `tfsdk:"agents_list"`
	GroupID    types.String `tfsdk:"group_id"`
	actionResultCode
}

func newAgentReloadResource() resource.Resource {
	return &actionResource[agentReloadModel]{spec: actionSpec[agentReloadModel]{
		name: "agent_reload",
		description: "Makes Wazuh 5.0 agents reload their configuration without restarting (PUT /agents/reload, /agents/{agent_id}/reload " +
			"or /agents/group/{group_id}/reload). Use triggers to reload after a configuration change.",
		wazuh5Only: true,
		attributes: mergeAttributes(map[string]schema.Attribute{
			"id":          idAttribute("Time the reload was requested."),
			"triggers":    triggersAttribute(),
			"agents_list": stringListAttribute("IDs of the agents to reload. Omit (and omit group_id) to reload every agent.", false, true),
			"group_id": schema.StringAttribute{
				Optional:      true,
				Description:   "Reload the agents of this group instead of agents_list.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
		}, resultAttributes("agents", true)),
		run: func(ctx context.Context, c *APIClient, m *agentReloadModel, diags *diag.Diagnostics) {
			ids := stringList(ctx, m.AgentsList, diags)
			path, query := "/agents/reload", values()
			switch {
			case m.GroupID.ValueString() != "":
				path = "/agents/group/" + pathEscape(m.GroupID.ValueString()) + "/reload"
			case len(ids) == 1:
				path = "/agents/" + pathEscape(ids[0]) + "/reload"
			case len(ids) > 1:
				query.Set("agents_list", joinIDs(ids))
			}
			out, err := doWazuh[any](ctx, c, http.MethodPut, path, query, nil)
			if err != nil {
				diags.AddError("Unable to reload agents", err.Error())
				return
			}
			actionFailure(out, "Reloading agents", diags)
			recordResultCode(&m.actionResultCode, out)
			m.ID = types.StringValue(nowCompact())
		},
	}}
}

// --- wazuh_cluster_reload ----------------------------------------------------

func newClusterReloadResource() resource.Resource {
	return &actionResource[nodesActionModel]{spec: actionSpec[nodesActionModel]{
		name: "cluster_reload",
		description: "Reloads the Wazuh 5.0 manager on cluster nodes (PUT /cluster/reload), applying configuration changes without a " +
			"full restart. Use triggers to reload after a configuration change.",
		wazuh5Only: true,
		attributes: mergeAttributes(map[string]schema.Attribute{
			"id":         idAttribute("Time the reload was requested."),
			"triggers":   triggersAttribute(),
			"nodes_list": stringListAttribute("Names of the nodes to reload. Omit to reload every node.", false, true),
		}, resultAttributes("nodes", false), waitAttributes()),
		run: func(ctx context.Context, c *APIClient, m *nodesActionModel, diags *diag.Diagnostics) {
			nodes := stringList(ctx, m.NodesList, diags)
			out, err := doWazuh[any](ctx, c, http.MethodPut, "/cluster/reload", values("nodes_list", joinIDs(nodes)), nil)
			if err != nil {
				diags.AddError("Unable to reload the cluster nodes", err.Error())
				return
			}
			actionFailure(out, "Reloading the cluster nodes", diags)
			recordResult(&m.actionResult, out)
			m.ID = types.StringValue(unixID("cluster-reload"))
			m.wait(ctx, c, nodes, diags)
		},
	}}
}

// --- wazuh_agent_vulnerability_scan ------------------------------------------

func newAgentVulnerabilityScanResource() resource.Resource {
	return &actionResource[agentRestartModel]{spec: actionSpec[agentRestartModel]{
		name:        "agent_vulnerability_scan",
		description: "Starts an on-demand vulnerability scan of agents (PUT /agents/scan/vulnerability, Wazuh 5.0).",
		wazuh5Only:  true,
		attributes: mergeAttributes(map[string]schema.Attribute{
			"id":          idAttribute("Time the scan was requested."),
			"triggers":    triggersAttribute(),
			"agents_list": stringListAttribute("IDs of the agents to scan. Omit to scan every agent.", false, true),
		}, resultAttributes("agents", true)),
		run: func(ctx context.Context, c *APIClient, m *agentRestartModel, diags *diag.Diagnostics) {
			ids := stringList(ctx, m.AgentsList, diags)
			// Without agents_list Wazuh scans every agent.
			q := values("agents_list", joinIDs(ids))
			out, err := doWazuh[any](ctx, c, http.MethodPut, "/agents/scan/vulnerability", q, nil)
			if err != nil {
				diags.AddError("Unable to start the vulnerability scan", err.Error())
				return
			}
			actionFailure(out, "Starting the vulnerability scan", diags)
			recordResultCode(&m.actionResultCode, out)
			m.ID = types.StringValue(nowCompact())
		},
	}}
}

// --- wazuh_enrollment_tokens_purge -------------------------------------------

type tokensPurgeModel struct {
	actionTriggers
	ID     types.String `tfsdk:"id"`
	Status types.String `tfsdk:"status"`
	actionResult
}

func newEnrollmentTokensPurgeResource() resource.Resource {
	status := optionalStringDefault("Tokens to remove: \"dead\" (revoked, expired or used up; the default) or \"all\" (every token, usable ones included).", "dead", true)
	status.Validators = []validator.String{stringvalidator.OneOf("dead", "all")}
	return &actionResource[tokensPurgeModel]{spec: actionSpec[tokensPurgeModel]{
		name: "enrollment_tokens_purge",
		description: "Removes enrollment tokens from the manager's store (DELETE /agents/enrollment-tokens, Wazuh 5.0). Revoking keeps a " +
			"token listed; purging removes it. Use triggers to purge again.",
		wazuh5Only: true,
		attributes: mergeAttributes(map[string]schema.Attribute{
			"id":       idAttribute("Time the purge was requested."),
			"triggers": triggersAttribute(),
			"status":   status,
		}, resultAttributes("tokens", false)),
		run: func(ctx context.Context, c *APIClient, m *tokensPurgeModel, diags *diag.Diagnostics) {
			out, err := doWazuhStrict[string](ctx, c, http.MethodDelete, "/agents/enrollment-tokens", values("status", m.Status.ValueString()), nil)
			if err != nil {
				diags.AddError("Unable to purge the enrollment tokens", err.Error())
				return
			}
			recordResult(&m.actionResult, out)
			m.ID = types.StringValue(nowCompact())
		},
	}}
}
