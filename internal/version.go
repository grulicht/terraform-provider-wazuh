package internal

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
)

// Wazuh 5.0 removed a large part of the server API: the ruleset files
// (/rules, /decoders, /lists), /manager/*, /logtest, /rootcheck, /syscheck,
// /events, /active-response, /agents/reconnect and /agents/node/{id}/restart,
// /cluster/analysisd/reload. The resources built on them check the server
// version first and explain what replaced them.

// requireWazuh4 adds an error and returns false when the server runs Wazuh 5
// or later. what names the Terraform type, replacement tells the user what to
// use instead.
func requireWazuh4(ctx context.Context, c *APIClient, what, replacement string, diags *diag.Diagnostics) bool {
	if c == nil {
		return true
	}
	major, err := c.majorVersion(ctx)
	if err != nil {
		diags.AddError("Unable to read the Wazuh version", err.Error())
		return false
	}
	if major < 5 {
		return true
	}
	version, _ := c.ServerVersion(ctx)
	detail := fmt.Sprintf("%s manages an API that Wazuh 5.0 removed from the server API; the server runs Wazuh %s.", what, version)
	if replacement != "" {
		detail += " " + replacement
	}
	diags.AddError(what+" requires Wazuh 4.x", detail)
	return false
}

// requireWazuh5 adds an error and returns false when the server runs a Wazuh
// older than 5.0.
func requireWazuh5(ctx context.Context, c *APIClient, what string, diags *diag.Diagnostics) bool {
	if c == nil {
		return true
	}
	major, err := c.majorVersion(ctx)
	if err != nil {
		diags.AddError("Unable to read the Wazuh version", err.Error())
		return false
	}
	if major >= 5 {
		return true
	}
	version, _ := c.ServerVersion(ctx)
	diags.AddError(what+" requires Wazuh 5.0 or later",
		fmt.Sprintf("%s uses an API added in Wazuh 5.0; the server runs Wazuh %s.", what, version))
	return false
}

// Replacement hints of the resources Wazuh 5.0 removed.
const (
	hintRuleset       = "Wazuh 5.0 manages rules, decoders and CDB lists as content of the Wazuh indexer and dashboard; keep this resource for 4.x managers only."
	hintManagerConfig = "On Wazuh 5.0 use wazuh_node_configuration, which manages the configuration of a cluster node (every 5.0 server is a cluster node)."
	hintManagerAction = "On Wazuh 5.0 use wazuh_node_restart or wazuh_cluster_reload, which act on the cluster nodes."
	hintRemoved       = "The endpoint has no replacement in the Wazuh 5.0 server API."
)
