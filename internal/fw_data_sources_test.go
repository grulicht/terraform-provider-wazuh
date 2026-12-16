package internal

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func TestDataSources(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	newFakeWazuh(m)
	cfg := mockProviderConfig(m) + `
resource "wazuh_group" "web" { group_id = "web" }
resource "wazuh_agent" "a" { name = "web-01" }
resource "wazuh_agent_group" "ag" {
  agent_id = wazuh_agent.a.id
  group_id = wazuh_group.web.group_id
}
resource "wazuh_role" "r" { name = "auditors" }
resource "wazuh_policy" "p" {
  name   = "read"
  policy = jsonencode({ actions = ["agent:read"], resources = ["*:*:*"], effect = "allow" })
}

data "wazuh_api_info" "i" {}
data "wazuh_agent" "by_name" {
  name       = wazuh_agent.a.name
  depends_on = [wazuh_agent_group.ag]
}
data "wazuh_agents" "all" { depends_on = [wazuh_agent.a] }
data "wazuh_agent_key" "k" { agent_id = wazuh_agent.a.id }
data "wazuh_groups" "g" { depends_on = [wazuh_group.web] }
data "wazuh_group_configuration" "web" {
  group_id   = wazuh_group.web.group_id
  depends_on = [wazuh_agent_group.ag]
}
data "wazuh_roles" "r" { depends_on = [wazuh_role.r] }
data "wazuh_role" "auditors" { name = wazuh_role.r.name }
data "wazuh_policy" "read" { name = wazuh_policy.p.name }
data "wazuh_policies" "all" { depends_on = [wazuh_policy.p] }
data "wazuh_security_config" "c" {}
data "wazuh_cluster_nodes" "n" {}
data "wazuh_config_validation" "v" {}
data "wazuh_rules" "r" { filename = "local_rules.xml" }
data "wazuh_decoders" "d" {}
data "wazuh_cdb_lists" "l" {}
`
	unitSteps(t, resource.TestStep{Config: cfg, Check: resource.ComposeAggregateTestCheckFunc(
		resource.TestCheckResourceAttr("data.wazuh_api_info.i", "api_version", "4.14.11"),
		resource.TestCheckResourceAttr("data.wazuh_api_info.i", "major_version", "4"),
		resource.TestCheckResourceAttr("data.wazuh_agent.by_name", "id", "001"),
		resource.TestCheckResourceAttr("data.wazuh_agent.by_name", "groups.#", "2"),
		resource.TestCheckResourceAttr("data.wazuh_agents.all", "ids.0", "001"),
		resource.TestCheckResourceAttr("data.wazuh_agent_key.k", "key", "generated-key-001"),
		resource.TestCheckResourceAttr("data.wazuh_groups.g", "names.#", "2"),
		resource.TestCheckResourceAttr("data.wazuh_group_configuration.web", "agents.0", "001"),
		resource.TestCheckResourceAttr("data.wazuh_roles.r", "items.0.name", "auditors"),
		resource.TestCheckResourceAttrPair("data.wazuh_role.auditors", "id", "wazuh_role.r", "id"),
		resource.TestCheckResourceAttr("data.wazuh_policy.read", "document", `{"actions":["agent:read"],"effect":"allow","resources":["*:*:*"]}`),
		resource.TestCheckResourceAttr("data.wazuh_policies.all", "items.#", "1"),
		resource.TestCheckResourceAttr("data.wazuh_security_config.c", "rbac_mode", "white"),
		resource.TestCheckResourceAttr("data.wazuh_cluster_nodes.n", "names.#", "2"),
		resource.TestCheckResourceAttr("data.wazuh_config_validation.v", "valid", "false"),
		resource.TestCheckResourceAttr("data.wazuh_config_validation.v", "nodes.1.name", "node02"),
		resource.TestCheckResourceAttr("data.wazuh_config_validation.v", "nodes.1.status", "KO"),
		resource.TestCheckResourceAttr("data.wazuh_rules.r", "items.0.level", "5"),
		resource.TestCheckResourceAttr("data.wazuh_rules.r", "items.0.groups.#", "2"),
		resource.TestCheckResourceAttr("data.wazuh_decoders.d", "items.0.name", "local"),
		resource.TestCheckResourceAttr("data.wazuh_cdb_lists.l", "items.#", "1"),
	)})
}

func TestDataSource_AgentNeedsIDOrName(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	unitSteps(t, resource.TestStep{
		Config:      mockProviderConfig(m) + `data "wazuh_agent" "x" {}`,
		ExpectError: regexp.MustCompile(`Exactly one of these attributes must be configured: \[id,name\]`),
	})
}

func TestWazuh5Resources(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	m.SetVersion("5.0.0")
	f := newFakeWazuh(m)
	cfg := mockProviderConfig(m) + `
resource "wazuh_enrollment_token" "t" {
  address     = "wazuh.example.com"
  ttl         = "12h"
  max_uses    = 10
  description = "web tier"
}
resource "wazuh_agent_reload" "all" {}
resource "wazuh_agent_reload" "group" {
  group_id = "default"
  triggers = { conf = "v1" }
}
resource "wazuh_cluster_reload" "c" { nodes_list = ["node01"] }
resource "wazuh_agent_vulnerability_scan" "s" { agents_list = ["001", "002"] }
data "wazuh_enrollment_tokens" "all" { depends_on = [wazuh_enrollment_token.t] }
`
	unitSteps(t,
		resource.TestStep{Config: cfg, Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("wazuh_enrollment_token.t", "id", "tok-1"),
			resource.TestCheckResourceAttr("wazuh_enrollment_token.t", "token", "secret-tok-1"),
			resource.TestCheckResourceAttr("wazuh_enrollment_token.t", "pin_hex", "ab12"),
			resource.TestCheckResourceAttr("wazuh_agent_vulnerability_scan.s", "total_affected", "2"),
			resource.TestCheckResourceAttr("data.wazuh_enrollment_tokens.all", "tokens.0.description", "web tier"),
			func(*terraform.State) error {
				for _, want := range []string{"/agents/reload", "/agents/group/default/reload", "/cluster/reload", "/agents/scan/vulnerability"} {
					if m.CountRequests("PUT", want) != 1 {
						return fmt.Errorf("PUT %s sent %d times", want, m.CountRequests("PUT", want))
					}
				}
				return nil
			},
		)},
		resource.TestStep{Config: cfg, ConfigPlanChecks: emptyPlan()},
		// Changing triggers sends the reload again.
		resource.TestStep{Config: regexp.MustCompile(`"v1"`).ReplaceAllString(cfg, `"v2"`), Check: func(*terraform.State) error {
			if n := m.CountRequests("PUT", "/agents/group/default/reload"); n != 2 {
				return fmt.Errorf("group reload sent %d times, want 2", n)
			}
			return nil
		}},
		// A token revoked outside Terraform is minted again.
		resource.TestStep{
			PreConfig: func() { f.mu.Lock(); f.tokens["tok-1"]["revoked"] = true; f.mu.Unlock() },
			Config:    regexp.MustCompile(`"v1"`).ReplaceAllString(cfg, `"v2"`), PlanOnly: true, ExpectNonEmptyPlan: true,
		},
	)
	if !f.tokens["tok-1"]["revoked"].(bool) {
		t.Fatal("destroy did not revoke the token")
	}
}

func TestWazuh5Resources_On4x(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	unitSteps(t, resource.TestStep{
		Config:      mockProviderConfig(m) + `resource "wazuh_cluster_reload" "c" {}`,
		ExpectError: regexp.MustCompile(`wazuh_cluster_reload requires Wazuh 5.0 or later(.|\n)*4.14.11`),
	})
}

func TestActionResources(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	newFakeWazuh(m)
	cfg := mockProviderConfig(m) + `
resource "wazuh_agent_restart" "one" { agents_list = ["001"] }
resource "wazuh_agent_restart" "many" { agents_list = ["001", "002"] }
resource "wazuh_agent_upgrade" "u" {
  agents_list     = ["001", "002"]
  upgrade_version = "4.14.2"
}
resource "wazuh_logtest" "l" {
  log_format = "syslog"
  location   = "logtest"
  event      = "Dec 16 10:00:00 host sshd[1]: Failed password for root"
}
resource "wazuh_syscheck" "s" { agent_id = "001" }
resource "wazuh_manager_restart" "m" {
  triggers = { config = "a" }
}
`
	unitSteps(t,
		resource.TestStep{Config: cfg, Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("wazuh_agent_upgrade.u", "affected_items.1.agent", "002"),
			resource.TestCheckResourceAttr("wazuh_agent_upgrade.u", "affected_items.1.task_id", "2"),
			resource.TestCheckResourceAttr("wazuh_logtest.l", "id", "abc123"),
			resource.TestCheckResourceAttr("wazuh_logtest.l", "alert", "true"),
			resource.TestCheckResourceAttr("wazuh_logtest.l", "output", `{"rule":{"id":"5715","level":3}}`),
			resource.TestCheckResourceAttr("wazuh_syscheck.s", "results_total_affected", "7"),
			func(*terraform.State) error {
				if m.CountRequests("PUT", "/agents/001/restart") != 1 || m.CountRequests("PUT", "/agents/restart") != 1 {
					return fmt.Errorf("restart requests: %d single, %d bulk", m.CountRequests("PUT", "/agents/001/restart"), m.CountRequests("PUT", "/agents/restart"))
				}
				if q := m.FindRequest("PUT", "/agents/upgrade").Query; !regexp.MustCompile(`upgrade_version=4.14.2`).MatchString(q) || regexp.MustCompile(`wpk_repo`).MatchString(q) {
					return fmt.Errorf("upgrade query: %s", q)
				}
				return nil
			},
		)},
		resource.TestStep{Config: cfg, ConfigPlanChecks: emptyPlan()},
		resource.TestStep{Config: regexp.MustCompile(`config = "a"`).ReplaceAllString(cfg, `config = "b"`), Check: func(*terraform.State) error {
			if n := m.CountRequests("PUT", "/manager/restart"); n != 2 {
				return fmt.Errorf("manager restarted %d times, want 2", n)
			}
			return nil
		}},
	)
	if m.CountRequests("DELETE", "/logtest/sessions/abc123") != 1 || m.CountRequests("DELETE", "/syscheck/001") != 1 {
		t.Fatal("destroy did not close the logtest session or clear the syscheck database")
	}
}

func TestActionResource_AllItemsFailed(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	m.On("PUT", "/agents/001/restart", RespondJSON(200, failedEnvelope(1707, "Cannot send request, agent is not active", "001")))
	unitSteps(t, resource.TestStep{
		Config:      mockProviderConfig(m) + `resource "wazuh_agent_restart" "r" { agents_list = ["001"] }`,
		ExpectError: regexp.MustCompile(`001: Cannot send request, agent is not active \(Wazuh error 1707\)`),
	})
}
