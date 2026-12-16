package internal

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Waiting for the manager after a restart or reload: Wazuh answers the request
// at once and restarts afterwards, so the next request of the plan could
// reach a manager that is going down. waitForReady polls the daemon status of
// the manager or nodes until every daemon that is not disabled runs.

// The delays are variables so tests can shorten them.
var (
	// waitInitialDelay lets the restart begin before the first poll.
	waitInitialDelay = 10 * time.Second
	waitPollInterval = 3 * time.Second
)

const defaultWaitTimeout = "5m"

// waitArgs are the arguments of the restarting resources; models embed it.
type waitArgs struct {
	WaitForReady types.Bool   `tfsdk:"wait_for_ready"`
	WaitTimeout  types.String `tfsdk:"wait_timeout"`
}

func waitAttributes() map[string]schema.Attribute {
	timeout := optionalStringDefault("How long wait_for_ready waits, as a Go duration (e.g. \"10m\").", defaultWaitTimeout, false)
	timeout.Validators = []validator.String{durationValidator{}}
	return map[string]schema.Attribute{
		"wait_for_ready": optionalBool("Wait until the restarted daemons run again (every daemon that is not disabled reports running), "+
			"so the following resources do not reach a manager that is going down.", true, false),
		"wait_timeout": timeout,
	}
}

// wait runs waitForReady when the arguments ask for it.
func (w *waitArgs) wait(ctx context.Context, c *APIClient, nodes []string, diags *diag.Diagnostics) {
	// Null when written by v1.0.0, which did not wait.
	if !w.WaitForReady.ValueBool() {
		return
	}
	timeout := w.WaitTimeout.ValueString()
	if timeout == "" {
		timeout = defaultWaitTimeout
	}
	d, err := time.ParseDuration(timeout)
	if err != nil {
		diags.AddError("Invalid wait_timeout", err.Error())
		return
	}
	if err := waitForReady(ctx, c, nodes, d); err != nil {
		diags.AddError("The Wazuh manager did not come back", err.Error())
	}
}

// waitForReady polls until every daemon of the nodes (the manager the API
// runs on when nodes is empty) that is not stopped runs, twice in a row.
func waitForReady(ctx context.Context, c *APIClient, nodes []string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := sleepCtx(ctx, waitInitialDelay); err != nil {
		return fmt.Errorf("gave up after %s", timeout)
	}
	ready, last := 0, ""
	for {
		ok, why := nodesReady(ctx, c, nodes)
		if ok {
			ready++
			if ready >= 2 {
				return nil
			}
		} else {
			ready, last = 0, why
		}
		if err := sleepCtx(ctx, waitPollInterval); err != nil {
			return fmt.Errorf("gave up after %s: %s", timeout, last)
		}
	}
}

func nodesReady(ctx context.Context, c *APIClient, nodes []string) (bool, string) {
	if len(nodes) == 0 {
		names, err := clusterNodeNames(ctx, c)
		if err != nil {
			return false, err.Error()
		}
		nodes = names
	}
	for _, node := range nodes {
		status, err := daemonStatus(ctx, c, node)
		if err != nil {
			return false, err.Error()
		}
		for daemon, s := range status {
			if s != "running" && s != "running (not ready)" && s != "stopped" {
				return false, fmt.Sprintf("%s is %s", daemon, s)
			}
		}
		if len(status) == 0 {
			return false, "no daemon status yet"
		}
	}
	return true, ""
}

// clusterNodeNames returns the cluster nodes, or [""] (the manager itself)
// on a 4.x manager without cluster.
func clusterNodeNames(ctx context.Context, c *APIClient) ([]string, error) {
	major, err := c.majorVersion(ctx)
	if err != nil {
		return nil, err
	}
	if major < 5 {
		running, err := clusterRunning(ctx, c)
		if err != nil {
			return nil, err
		}
		if !running {
			return []string{""}, nil
		}
	}
	out, err := doWazuhStrict[struct {
		Name string `json:"name"`
	}](ctx, c, http.MethodGet, "/cluster/nodes", values("select", "name"), nil)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(out.Data.AffectedItems))
	for _, n := range out.Data.AffectedItems {
		names = append(names, n.Name)
	}
	return names, nil
}
