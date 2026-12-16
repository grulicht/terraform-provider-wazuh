package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// The manager and cluster action resources: restarts, reloads, events,
// active responses, logtest and the rootcheck / syscheck scans.

func unixID(prefix string) string { return fmt.Sprintf("%s-%d", prefix, time.Now().Unix()) }

// --- wazuh_manager_restart ---------------------------------------------------

type managerRestartModel struct {
	actionTriggers
	waitArgs
	ID types.String `tfsdk:"id"`
	actionResult
}

func newManagerRestartResource() resource.Resource {
	return &actionResource[managerRestartModel]{spec: actionSpec[managerRestartModel]{
		name:        "manager_restart",
		description: "Restarts the Wazuh manager (PUT /manager/restart). Wazuh 4.x only; on Wazuh 5.0 use wazuh_node_restart.",
		wazuh4Only:  hintManagerAction,
		attributes: mergeAttributes(map[string]schema.Attribute{
			"id":       idAttribute("Time the restart was requested."),
			"triggers": triggersAttribute(),
		}, resultAttributes("managers", false), waitAttributes()),
		run: func(ctx context.Context, c *APIClient, m *managerRestartModel, diags *diag.Diagnostics) {
			out, err := doWazuhStrict[any](ctx, c, http.MethodPut, "/manager/restart", nil, nil)
			if err != nil {
				diags.AddError("Unable to restart the manager", err.Error())
				return
			}
			recordResult(&m.actionResult, out)
			m.ID = types.StringValue(nowCompact())
			m.wait(ctx, c, []string{""}, diags)
		},
	}}
}

// --- wazuh_node_restart ------------------------------------------------------

type nodesActionModel struct {
	actionTriggers
	waitArgs
	ID        types.String `tfsdk:"id"`
	NodesList types.List   `tfsdk:"nodes_list"`
	actionResult
}

func newNodeRestartResource() resource.Resource {
	return &actionResource[nodesActionModel]{spec: actionSpec[nodesActionModel]{
		name: "node_restart",
		description: "Restarts Wazuh cluster nodes (PUT /cluster/restart). On Wazuh 4.x the cluster must be enabled; " +
			"every Wazuh 5.0 server is a cluster node. The restart is sent again whenever nodes_list changes.",
		attributes: mergeAttributes(map[string]schema.Attribute{
			"id":         idAttribute("Time the restart was requested (node-restart-<unix time>)."),
			"triggers":   triggersAttribute(),
			"nodes_list": stringListAttribute("Names of the nodes to restart. Omit to restart every node.", false, true),
		}, resultAttributes("nodes", false), waitAttributes()),
		importAttr: "id",
		run: func(ctx context.Context, c *APIClient, m *nodesActionModel, diags *diag.Diagnostics) {
			nodes := stringList(ctx, m.NodesList, diags)
			out, err := doWazuh[any](ctx, c, http.MethodPut, "/cluster/restart", values("nodes_list", joinIDs(nodes)), nil)
			if err != nil {
				diags.AddError("Unable to restart the cluster nodes", err.Error())
				return
			}
			actionFailure(out, "Restarting the cluster nodes", diags)
			recordResult(&m.actionResult, out)
			m.ID = types.StringValue(unixID("node-restart"))
			m.wait(ctx, c, nodes, diags)
		},
	}}
}

// --- wazuh_node_analysisd_reload ---------------------------------------------

func newNodeAnalysisdReloadResource() resource.Resource {
	return &actionResource[nodesActionModel]{spec: actionSpec[nodesActionModel]{
		name: "node_analysisd_reload",
		description: "Reloads the ruleset (analysisd) of Wazuh cluster nodes (PUT /cluster/analysisd/reload). Wazuh 4.x only; " +
			"on Wazuh 5.0 use wazuh_cluster_reload.",
		wazuh4Only: "Use wazuh_cluster_reload, which reloads the configuration of the 5.0 cluster nodes.",
		attributes: mergeAttributes(map[string]schema.Attribute{
			"id":         idAttribute("Time the reload was requested (analysisd-reload-<unix time>)."),
			"triggers":   triggersAttribute(),
			"nodes_list": stringListAttribute("Names of the nodes to reload. Omit to reload every node.", false, true),
		}, resultAttributes("nodes", false), waitAttributes()),
		importAttr: "id",
		run: func(ctx context.Context, c *APIClient, m *nodesActionModel, diags *diag.Diagnostics) {
			nodes := stringList(ctx, m.NodesList, diags)
			out, err := doWazuh[any](ctx, c, http.MethodPut, "/cluster/analysisd/reload", values("nodes_list", joinIDs(nodes)), nil)
			if err != nil {
				diags.AddError("Unable to reload analysisd", err.Error())
				return
			}
			actionFailure(out, "Reloading analysisd", diags)
			recordResult(&m.actionResult, out)
			m.ID = types.StringValue(unixID("analysisd-reload"))
			m.wait(ctx, c, nodes, diags)
		},
	}}
}

// --- wazuh_manager_analysisd_reload ------------------------------------------

func newManagerAnalysisdReloadResource() resource.Resource {
	return &actionResource[managerRestartModel]{spec: actionSpec[managerRestartModel]{
		name: "manager_analysisd_reload",
		description: "Reloads the ruleset (analysisd) of a standalone Wazuh manager (PUT /manager/analysisd/reload), " +
			"e.g. after changing rules or decoders. Wazuh 4.x only; a 4.x cluster uses wazuh_node_analysisd_reload.",
		wazuh4Only: "Use wazuh_cluster_reload.",
		attributes: mergeAttributes(map[string]schema.Attribute{
			"id":       idAttribute("Time the reload was requested."),
			"triggers": triggersAttribute(),
		}, resultAttributes("managers", false), waitAttributes()),
		run: func(ctx context.Context, c *APIClient, m *managerRestartModel, diags *diag.Diagnostics) {
			out, err := doWazuhStrict[any](ctx, c, http.MethodPut, "/manager/analysisd/reload", nil, nil)
			if err != nil {
				diags.AddError("Unable to reload analysisd", err.Error())
				return
			}
			recordResult(&m.actionResult, out)
			m.ID = types.StringValue(nowCompact())
			m.wait(ctx, c, []string{""}, diags)
		},
	}}
}

// --- wazuh_event -------------------------------------------------------------

type eventModel struct {
	actionTriggers
	ID     types.String `tfsdk:"id"`
	Events types.List   `tfsdk:"events"`
	actionResult
}

func newEventResource() resource.Resource {
	events := stringListAttribute("Events to ingest (plain text or JSON strings), at most 100.", true, true)
	events.Validators = []validator.List{listvalidator.SizeBetween(1, 100)}
	return &actionResource[eventModel]{spec: actionSpec[eventModel]{
		name:        "event",
		description: "Sends events to analysisd (POST /events). Wazuh 4.x only. The events are sent again whenever the list changes.",
		wazuh4Only:  hintRemoved,
		attributes: mergeAttributes(map[string]schema.Attribute{
			"id":       idAttribute("Time the events were sent (events-<unix time>)."),
			"triggers": triggersAttribute(),
			"events":   events,
		}, resultAttributes("events", false)),
		importAttr: "id",
		run: func(ctx context.Context, c *APIClient, m *eventModel, diags *diag.Diagnostics) {
			list := stringList(ctx, m.Events, diags)
			out, err := doWazuhStrict[any](ctx, c, http.MethodPost, "/events", nil, map[string]any{"events": list})
			if err != nil {
				diags.AddError("Unable to send events", err.Error())
				return
			}
			recordResult(&m.actionResult, out)
			m.ID = types.StringValue(unixID("events"))
		},
	}}
}

// --- wazuh_active_response ---------------------------------------------------

type activeResponseModel struct {
	actionTriggers
	ID            types.String `tfsdk:"id"`
	Command       types.String `tfsdk:"command"`
	Arguments     types.List   `tfsdk:"arguments"`
	AgentsList    types.List   `tfsdk:"agents_list"`
	Message       types.String `tfsdk:"message"`
	TotalAffected types.Int64  `tfsdk:"total_affected"`
	Timestamp     types.String `tfsdk:"timestamp"`
}

func newActiveResponseResource() resource.Resource {
	return &actionResource[activeResponseModel]{spec: actionSpec[activeResponseModel]{
		name:        "active_response",
		description: "Runs an active response command on agents (PUT /active-response). Wazuh 4.x only. The command runs again whenever an argument changes.",
		wazuh4Only:  hintRemoved,
		attributes: map[string]schema.Attribute{
			"id":             idAttribute("Command and time of the run (<command>-<unix time>)."),
			"triggers":       triggersAttribute(),
			"command":        requiredString("Active response command to run, as defined in the manager configuration. A name starting with '!' runs a script.", true),
			"arguments":      stringListAttribute("Arguments of the command.", false, true),
			"agents_list":    stringListAttribute("IDs of the agents to run the command on. Omit to run it on every agent.", false, true),
			"message":        computedString("Message Wazuh returned for the request."),
			"total_affected": computedInt64("Number of agents the command was sent to."),
			"timestamp":      computedString("UTC time (RFC 3339) the command was sent."),
		},
		importAttr: "id",
		run: func(ctx context.Context, c *APIClient, m *activeResponseModel, diags *diag.Diagnostics) {
			args := stringList(ctx, m.Arguments, diags)
			agents := stringList(ctx, m.AgentsList, diags)
			if args == nil {
				args = []string{}
			}
			body := map[string]any{"command": m.Command.ValueString(), "arguments": args}
			out, err := doWazuh[any](ctx, c, http.MethodPut, "/active-response", values("agents_list", joinIDs(agents)), body)
			if err != nil {
				diags.AddError("Unable to run the active response", err.Error())
				return
			}
			actionFailure(out, "Running the active response", diags)
			m.Message = types.StringValue(out.Message)
			m.TotalAffected = types.Int64Value(out.Data.TotalAffectedItems)
			m.Timestamp = types.StringValue(nowRFC3339())
			m.ID = types.StringValue(unixID(m.Command.ValueString()))
		},
	}}
}

// --- wazuh_logtest -----------------------------------------------------------

type logtestModel struct {
	actionTriggers
	ID        types.String `tfsdk:"id"`
	LogFormat types.String `tfsdk:"log_format"`
	Location  types.String `tfsdk:"location"`
	Event     types.String `tfsdk:"event"`
	Token     types.String `tfsdk:"token"`
	Alert     types.Bool   `tfsdk:"alert"`
	Codemsg   types.Int64  `tfsdk:"codemsg"`
	Messages  types.List   `tfsdk:"messages"`
	Output    types.String `tfsdk:"output"`
	Timestamp types.String `tfsdk:"timestamp"`
}

func newLogtestResource() resource.Resource {
	return &actionResource[logtestModel]{spec: actionSpec[logtestModel]{
		name: "logtest",
		description: "Runs an event through the ruleset with logtest (PUT /logtest) and records the result; destroying the resource " +
			"closes the logtest session (DELETE /logtest/sessions/{token}). Wazuh 4.x only.",
		wazuh4Only: hintRemoved,
		attributes: map[string]schema.Attribute{
			"id":         idAttribute("Logtest session token."),
			"triggers":   triggersAttribute(),
			"log_format": requiredString("Log format of the event (e.g. syslog, json, eventchannel, command).", true),
			"location":   requiredString("Location (path) the event comes from.", true),
			"event":      requiredString("Event (log line) to test.", true),
			"token": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Logtest session to run the event in. Omit to start a new session.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
					stringplanmodifier.RequiresReplace(),
				},
			},
			"alert":     computedBool("Whether the event raised an alert."),
			"codemsg":   computedInt64("Code logtest returned (0 success, 1 with warnings)."),
			"messages":  schema.ListAttribute{Computed: true, ElementType: types.StringType, Description: "Messages logtest returned."},
			"output":    computedString("Logtest output (the decoded event and the matched rule) as JSON."),
			"timestamp": computedString("UTC time (RFC 3339) the test ran."),
		},
		importAttr: "token",
		run: func(ctx context.Context, c *APIClient, m *logtestModel, diags *diag.Diagnostics) {
			body := map[string]any{
				"log_format": m.LogFormat.ValueString(),
				"location":   m.Location.ValueString(),
				"event":      m.Event.ValueString(),
			}
			if t := m.Token.ValueString(); t != "" {
				body["token"] = t
			}
			var out struct {
				Error int `json:"error"`
				Data  struct {
					Messages []string        `json:"messages"`
					Token    string          `json:"token"`
					Output   json.RawMessage `json:"output"`
					Alert    bool            `json:"alert"`
					Codemsg  int64           `json:"codemsg"`
				} `json:"data"`
			}
			if err := doJSON(ctx, c, http.MethodPut, "/logtest", nil, body, &out); err != nil {
				diags.AddError("Unable to run logtest", err.Error())
				return
			}
			if out.Error != 0 {
				diags.AddError("Logtest failed", fmt.Sprintf("Wazuh error %d: %v", out.Error, out.Data.Messages))
				return
			}
			output := ""
			if len(out.Data.Output) > 0 && string(out.Data.Output) != "null" {
				if n, err := normalizeJSON(string(out.Data.Output)); err == nil {
					output = n
				}
			}
			m.Token = types.StringValue(out.Data.Token)
			m.Messages = stringListValue(out.Data.Messages)
			m.Alert = types.BoolValue(out.Data.Alert)
			m.Codemsg = types.Int64Value(out.Data.Codemsg)
			m.Output = types.StringValue(output)
			m.Timestamp = types.StringValue(nowRFC3339())
			if out.Data.Token != "" {
				m.ID = types.StringValue(out.Data.Token)
			} else {
				m.ID = types.StringValue(unixID("logtest"))
			}
		},
		del: func(ctx context.Context, c *APIClient, m *logtestModel, diags *diag.Diagnostics) {
			token := m.Token.ValueString()
			if token == "" {
				return
			}
			_, err := doRequest(ctx, c, http.MethodDelete, "/logtest/sessions/"+pathEscape(token), nil, "", nil)
			if err != nil && !isAPINotFound(err) {
				diags.AddError("Unable to close the logtest session", err.Error())
			}
		},
	}}
}

// --- wazuh_rootcheck / wazuh_syscheck ----------------------------------------

type scanModel struct {
	actionTriggers
	ID                   types.String `tfsdk:"id"`
	AgentID              types.String `tfsdk:"agent_id"`
	ScanMessage          types.String `tfsdk:"scan_message"`
	ScanTotalAffected    types.Int64  `tfsdk:"scan_total_affected"`
	ScanTotalFailed      types.Int64  `tfsdk:"scan_total_failed"`
	ResultsMessage       types.String `tfsdk:"results_message"`
	ResultsTotalAffected types.Int64  `tfsdk:"results_total_affected"`
	ResultsTotalFailed   types.Int64  `tfsdk:"results_total_failed"`
	LastScanTimestamp    types.String `tfsdk:"last_scan_timestamp"`
}

// newScanResource builds wazuh_rootcheck and wazuh_syscheck: create starts a
// scan of the agent, read counts its findings, destroy clears them.
func newScanResource(name, endpoint, what string) resource.Resource {
	return &actionResource[scanModel]{spec: actionSpec[scanModel]{
		name: name,
		description: fmt.Sprintf("Runs a %[1]s scan on an agent (PUT /%[2]s), tracks the number of findings (GET /%[2]s/{agent_id}) "+
			"and clears them on destroy (DELETE /%[2]s/{agent_id}). Wazuh 4.x only: Wazuh 5.0 stores the findings in the Wazuh indexer.", what, endpoint),
		wazuh4Only: "Wazuh 5.0 stores " + what + " findings in the Wazuh indexer, outside the server API.",
		attributes: map[string]schema.Attribute{
			"id":                     idAttribute("Agent ID."),
			"triggers":               triggersAttribute(),
			"agent_id":               requiredString("ID of the agent to scan (e.g. \"001\").", true),
			"scan_message":           stableString("Message Wazuh returned when the scan was started."),
			"scan_total_affected":    computedInt64("Number of agents the scan was started on."),
			"scan_total_failed":      computedInt64("Number of agents the scan could not be started on."),
			"results_message":        computedString("Message Wazuh returned when the findings were read."),
			"results_total_affected": computedInt64("Number of " + what + " findings of the agent."),
			"results_total_failed":   computedInt64("Number of findings that could not be read."),
			"last_scan_timestamp":    stableString("UTC time (RFC 3339) the scan was started."),
		},
		importAttr: "agent_id",
		run: func(ctx context.Context, c *APIClient, m *scanModel, diags *diag.Diagnostics) {
			agent := m.AgentID.ValueString()
			out, err := doWazuhStrict[any](ctx, c, http.MethodPut, "/"+endpoint, values("agents_list", agent), nil)
			if err != nil {
				diags.AddError("Unable to start the "+what+" scan of agent "+agent, err.Error())
				return
			}
			m.ID = types.StringValue(agent)
			m.ScanMessage = types.StringValue(out.Message)
			m.ScanTotalAffected = types.Int64Value(out.Data.TotalAffectedItems)
			m.ScanTotalFailed = types.Int64Value(out.Data.TotalFailedItems)
			m.LastScanTimestamp = types.StringValue(nowRFC3339())
			readScanResults(ctx, c, endpoint, m, func() {}, diags)
		},
		read: func(ctx context.Context, c *APIClient, m *scanModel, gone func(), diags *diag.Diagnostics) {
			readScanResults(ctx, c, endpoint, m, gone, diags)
		},
		del: func(ctx context.Context, c *APIClient, m *scanModel, diags *diag.Diagnostics) {
			_, err := doRequest(ctx, c, http.MethodDelete, "/"+endpoint+"/"+pathEscape(m.ID.ValueString()), nil, "", nil)
			if err != nil && !isAPINotFound(err) {
				diags.AddError("Unable to clear the "+what+" findings", err.Error())
			}
		},
	}}
}

func readScanResults(ctx context.Context, c *APIClient, endpoint string, m *scanModel, gone func(), diags *diag.Diagnostics) {
	agent := m.ID.ValueString()
	out, err := doWazuh[json.RawMessage](ctx, c, http.MethodGet, "/"+endpoint+"/"+pathEscape(agent), values("limit", "1"), nil)
	if isAPINotFound(err) {
		gone()
		return
	}
	if err != nil {
		diags.AddError("Unable to read the findings of agent "+agent, err.Error())
		return
	}
	if ferr := out.failure(); ferr != nil {
		if isAPINotFound(ferr) {
			gone()
			return
		}
		diags.AddError("Unable to read the findings of agent "+agent, ferr.Error())
		return
	}
	m.AgentID = types.StringValue(agent)
	m.ResultsMessage = types.StringValue(out.Message)
	m.ResultsTotalAffected = types.Int64Value(out.Data.TotalAffectedItems)
	m.ResultsTotalFailed = types.Int64Value(out.Data.TotalFailedItems)
	if m.ScanMessage.IsNull() || m.ScanMessage.IsUnknown() {
		m.ScanMessage = types.StringValue("")
	}
	if m.LastScanTimestamp.IsNull() || m.LastScanTimestamp.IsUnknown() {
		m.LastScanTimestamp = types.StringValue("")
	}
	if m.ScanTotalAffected.IsNull() || m.ScanTotalAffected.IsUnknown() {
		m.ScanTotalAffected = types.Int64Value(0)
	}
	if m.ScanTotalFailed.IsNull() || m.ScanTotalFailed.IsUnknown() {
		m.ScanTotalFailed = types.Int64Value(0)
	}
}

func newRootcheckResource() resource.Resource {
	return newScanResource("rootcheck", "rootcheck", "rootcheck")
}

func newSyscheckResource() resource.Resource {
	return newScanResource("syscheck", "syscheck", "syscheck (FIM)")
}
