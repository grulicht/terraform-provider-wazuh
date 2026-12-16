package internal

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"
)

// Acceptance tests against a real Wazuh server: TF_ACC=1 and WAZUH_ENDPOINT,
// WAZUH_USER, WAZUH_PASSWORD (make testacc after make up). Each creates its
// objects, checks an empty plan, imports, detects a change made through the
// API and destroys.

func accSteps(t *testing.T, steps ...resource.TestStep) {
	t.Helper()
	for i := range steps {
		steps[i].ProtoV5ProviderFactories = testProtoV5Factories
	}
	resource.Test(t, resource.TestCase{PreCheck: func() { accPreCheck(t) }, Steps: steps})
}

func accName(prefix string) string { return prefix + "-" + acctest.RandString(6) }

// accAPI runs a request against the acceptance server, for changes made
// outside Terraform.
func accAPI(t *testing.T, method, path string, query map[string]string) {
	t.Helper()
	q := values()
	for k, v := range query {
		q.Set(k, v)
	}
	if _, err := doRequest(context.Background(), accClient(t), method, path, q, "", nil); err != nil {
		t.Fatal(err)
	}
}

func TestAccGroupAndConfiguration(t *testing.T) {
	group := accName("tf-acc")
	conf := func(format string) string {
		return accProvider + fmt.Sprintf(`
resource "wazuh_group" "g" { group_id = %q }
resource "wazuh_group_configuration" "c" {
  group_id          = wazuh_group.g.group_id
  configuration_xml = <<-EOT
    <agent_config>
      <localfile>
        <log_format>%s</log_format>
        <location>/var/log/tf-acc.log</location>
      </localfile>
    </agent_config>
  EOT
}`, group, format)
	}
	accSteps(t,
		resource.TestStep{Config: conf("syslog")},
		resource.TestStep{Config: conf("syslog"), ConfigPlanChecks: emptyPlan()},
		resource.TestStep{Config: conf("json")},
		resource.TestStep{Config: conf("json"), ConfigPlanChecks: emptyPlan()},
		resource.TestStep{Config: conf("json"), ResourceName: "wazuh_group.g", ImportState: true, ImportStateId: group, ImportStateVerify: true},
		resource.TestStep{
			PreConfig: func() { accAPI(t, http.MethodDelete, "/groups", map[string]string{"groups_list": group}) },
			Config:    conf("json"), PlanOnly: true, ExpectNonEmptyPlan: true,
		},
	)
}

func TestAccAgentAndGroup(t *testing.T) {
	name, group := accName("tf-acc-agent"), accName("tf-acc")
	cfg := accProvider + fmt.Sprintf(`
resource "wazuh_group" "g" { group_id = %q }
resource "wazuh_agent" "a" {
  name             = %q
  ip               = "any"
  purge_on_destroy = true
}
resource "wazuh_agent_group" "ag" {
  agent_id = wazuh_agent.a.id
  group_id = wazuh_group.g.group_id
}
data "wazuh_agent" "a" {
  id         = wazuh_agent.a.id
  depends_on = [wazuh_agent_group.ag]
}
data "wazuh_group_configuration" "g" {
  group_id   = wazuh_group.g.group_id
  depends_on = [wazuh_agent_group.ag]
}`, group, name)
	accSteps(t,
		resource.TestStep{Config: cfg, Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttrSet("wazuh_agent.a", "key"),
			resource.TestCheckResourceAttr("wazuh_agent.a", "status", "never_connected"),
			resource.TestCheckResourceAttr("data.wazuh_agent.a", "name", name),
			resource.TestCheckTypeSetElemAttr("data.wazuh_agent.a", "groups.*", group),
			resource.TestCheckResourceAttrPair("data.wazuh_group_configuration.g", "agents.0", "wazuh_agent.a", "id"),
		)},
		resource.TestStep{Config: cfg, ConfigPlanChecks: emptyPlan()},
		resource.TestStep{
			Config: cfg, ResourceName: "wazuh_agent.a", ImportState: true, ImportStateIdFunc: attrOf("wazuh_agent.a", "id"),
			ImportStateVerify: true, ImportStateVerifyIgnore: []string{"purge_on_destroy"},
		},
		resource.TestStep{
			Config: cfg, ResourceName: "wazuh_agent_group.ag", ImportState: true,
			ImportStateIdFunc: func(s *terraform.State) (string, error) {
				id, err := attrOf("wazuh_agent.a", "id")(s)
				return id + ":" + group, err
			}, ImportStateVerify: true, ImportStateVerifyIgnore: []string{"message", "total_affected", "total_failed", "error_code", "timestamp"},
		},
		resource.TestStep{
			PreConfig: func() {
				id := agentIDByName(t, name)
				accAPI(t, http.MethodDelete, "/agents/"+id+"/group/"+group, nil)
			},
			Config: cfg, PlanOnly: true, ExpectNonEmptyPlan: true,
		},
	)
}

func agentIDByName(t *testing.T, name string) string {
	t.Helper()
	agents, err := listAll[wazuhAgent](context.Background(), accClient(t), "/agents", values("name", name))
	if err != nil || len(agents) != 1 {
		t.Fatalf("agent %s: %v (%d found)", name, err, len(agents))
	}
	return agents[0].ID
}

func TestAccRBAC(t *testing.T) {
	user, role := accName("tfacc"), accName("tf-acc")
	conf := func(effect string, runAs bool) string {
		return accProvider + fmt.Sprintf(`
resource "wazuh_user" "u" {
  username     = %q
  password     = "Tf-Acc-Passw0rd!2026"
  allow_run_as = %t
}
resource "wazuh_role" "r" { name = %q }
resource "wazuh_policy" "p" {
  name   = "${wazuh_role.r.name}-policy"
  policy = jsonencode({ actions = ["agent:read"], resources = ["agent:id:*"], effect = %q })
}
resource "wazuh_security_rule" "s" {
  name = "${wazuh_role.r.name}-rule"
  rule = jsonencode({ MATCH = { definition = "tf-acc" } })
}
resource "wazuh_role_user" "ru" {
  user_id  = wazuh_user.u.id
  role_ids = [wazuh_role.r.id]
}
resource "wazuh_policy_role" "pr" {
  role_id    = wazuh_role.r.id
  policy_ids = [tonumber(wazuh_policy.p.id)]
}
resource "wazuh_security_rule_role" "sr" {
  role_id  = wazuh_role.r.id
  rule_ids = [tonumber(wazuh_security_rule.s.id)]
}
data "wazuh_role" "admin" { name = "administrator" }
data "wazuh_role" "mine" {
  name       = wazuh_role.r.name
  depends_on = [wazuh_policy_role.pr, wazuh_security_rule_role.sr, wazuh_role_user.ru]
}`, user, runAs, role, effect)
	}
	accSteps(t,
		resource.TestStep{Config: conf("allow", false), Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("data.wazuh_role.admin", "id", "1"),
			resource.TestCheckResourceAttr("data.wazuh_role.mine", "policies.#", "1"),
			resource.TestCheckResourceAttr("data.wazuh_role.mine", "rules.#", "1"),
			resource.TestCheckResourceAttr("data.wazuh_role.mine", "users.#", "1"),
		)},
		resource.TestStep{Config: conf("allow", false), ConfigPlanChecks: emptyPlan()},
		resource.TestStep{Config: conf("deny", true), Check: resource.TestCheckResourceAttr("wazuh_user.u", "allow_run_as", "true")},
		resource.TestStep{Config: conf("deny", true), ConfigPlanChecks: emptyPlan()},
		resource.TestStep{
			Config: conf("deny", true), ResourceName: "wazuh_policy.p", ImportState: true,
			ImportStateIdFunc: attrOf("wazuh_policy.p", "id"), ImportStateVerify: true,
		},
		resource.TestStep{
			Config: conf("deny", true), ResourceName: "wazuh_user.u", ImportState: true,
			ImportStateIdFunc: attrOf("wazuh_user.u", "id"), ImportStateVerify: true, ImportStateVerifyIgnore: []string{"password"},
		},
	)
}

// TestAccSecurityConfig changes the security configuration, which revokes
// every token: the provider has to log in again for the following requests.
func TestAccSecurityConfig(t *testing.T) {
	conf := func(timeout int) string {
		return accProvider + fmt.Sprintf(`
resource "wazuh_security_config" "c" { auth_token_exp_timeout = %d }
resource "wazuh_group" "after" {
  group_id   = "tf-acc-after-revoke-%d"
  depends_on = [wazuh_security_config.c]
}`, timeout, timeout)
	}
	accSteps(t,
		resource.TestStep{Config: conf(1200)},
		resource.TestStep{Config: conf(1200), ConfigPlanChecks: emptyPlan()},
		resource.TestStep{Config: conf(1500)},
	)
}

func TestAccRulesetFiles(t *testing.T) {
	accPreCheck(t)
	accRequireWazuh4(t)
	file, list := accName("tf_acc")+".xml", "tf-acc-list-"+acctest.RandString(6)
	conf := func(level int) string {
		return accProvider + fmt.Sprintf(`
resource "wazuh_rule" "r" {
  filename = %q
  content  = <<-EOT
    <group name="tf_acc,">
      <rule id="199001" level="%d">
        <match>tf-acc-marker</match>
        <description>Terraform acceptance test</description>
      </rule>
    </group>
  EOT
}
resource "wazuh_cdb_list" "l" {
  filename = %q
  content  = "10.0.0.1:blocked\n"
}
data "wazuh_rules" "r" {
  filename   = wazuh_rule.r.filename
  depends_on = [wazuh_rule.r]
}`, file, level, list)
	}
	accSteps(t,
		resource.TestStep{Config: conf(3), Check: resource.TestCheckResourceAttr("data.wazuh_rules.r", "items.0.id", "199001")},
		resource.TestStep{Config: conf(3), ConfigPlanChecks: emptyPlan()},
		resource.TestStep{Config: conf(5), Check: resource.TestCheckResourceAttr("data.wazuh_rules.r", "items.0.level", "5")},
		resource.TestStep{
			Config: conf(5), ResourceName: "wazuh_rule.r", ImportState: true, ImportStateId: file,
			ImportStateVerify: true, ImportStateVerifyIgnore: []string{"content"},
		},
	)
}

func TestAccDataSources(t *testing.T) {
	accPreCheck(t)
	// The 4.x manager is agent 000; Wazuh 5.0 has no such agent.
	managerAgent := resource.TestCheckResourceAttr("data.wazuh_agents.manager", "ids.0", "000")
	if accMajor(t) >= 5 {
		managerAgent = resource.TestCheckResourceAttr("data.wazuh_agents.manager", "ids.#", "0")
	}
	accSteps(t, resource.TestStep{
		Config: accProvider + `
data "wazuh_api_info" "i" {}
data "wazuh_agents" "manager" { q = "id=000" }
data "wazuh_groups" "all" {}
data "wazuh_users" "all" {}
data "wazuh_policies" "all" {}
data "wazuh_security_rules" "all" {}
data "wazuh_security_config" "c" {}
data "wazuh_config_validation" "v" {}
`,
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttrSet("data.wazuh_api_info.i", "api_version"),
			managerAgent,
			resource.TestCheckTypeSetElemAttr("data.wazuh_groups.all", "names.*", "default"),
			resource.TestCheckResourceAttrSet("data.wazuh_users.all", "items.0.name"),
			resource.TestCheckResourceAttrSet("data.wazuh_policies.all", "items.0.document"),
			resource.TestCheckResourceAttr("data.wazuh_config_validation.v", "valid", "true"),
		),
	})
}

func TestAccWazuh5(t *testing.T) {
	accPreCheck(t)
	accRequireWazuh5(t)
	cfg := accProvider + fmt.Sprintf(`
data "wazuh_cluster_nodes" "n" {}
resource "wazuh_cluster_reload" "r" {
  nodes_list = data.wazuh_cluster_nodes.n.names
  triggers   = { run = "1" }
}
resource "wazuh_enrollment_token" "t" {
  address     = "wazuh.manager"
  ttl         = "1h"
  max_uses    = 5
  description = "terraform acceptance test"
}
resource "wazuh_agent" "a" { name = %q }
data "wazuh_agent_key" "k" { agent_id = wazuh_agent.a.id }
data "wazuh_enrollment_tokens" "t" { depends_on = [wazuh_enrollment_token.t] }`, accName("tf-acc-agent"))
	accSteps(t,
		resource.TestStep{Config: cfg, Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttrSet("data.wazuh_cluster_nodes.n", "names.0"),
			resource.TestCheckResourceAttrSet("wazuh_enrollment_token.t", "token"),
			resource.TestCheckResourceAttrSet("wazuh_enrollment_token.t", "pin_hex"),
			resource.TestCheckResourceAttrPair("data.wazuh_agent_key.k", "key", "wazuh_agent.a", "key"),
			resource.TestCheckTypeSetElemNestedAttrs("data.wazuh_enrollment_tokens.t", "tokens.*", map[string]string{"description": "terraform acceptance test", "revoked": "false"}),
		)},
		resource.TestStep{Config: cfg, ConfigPlanChecks: emptyPlan()},
		resource.TestStep{
			Config: cfg, ResourceName: "wazuh_enrollment_token.t", ImportState: true,
			ImportStateIdFunc: attrOf("wazuh_enrollment_token.t", "id"), ImportStateVerify: true,
			ImportStateVerifyIgnore: []string{"token", "ttl", "pin_hex"},
		},
	)
}

// TestAccCluster runs against a Wazuh 4.x cluster (WAZUH_ACC_CLUSTER=1, make
// acc-up WAZUH_CLUSTER=1): it uploads the worker's own configuration again,
// restarts the worker and waits for it, reloads analysisd and reads the
// cluster data sources.
func TestAccCluster(t *testing.T) {
	accPreCheck(t)
	if os.Getenv("WAZUH_ACC_CLUSTER") != "1" {
		t.Skip("WAZUH_ACC_CLUSTER=1 runs the tests of a Wazuh cluster")
	}
	accRequireWazuh4(t)
	conf, err := doRequest(context.Background(), accClient(t), http.MethodGet, "/cluster/worker01/configuration", values("raw", "true"), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/worker01.conf", conf, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := accProvider + fmt.Sprintf(`
data "wazuh_cluster_nodes" "all" {}
data "wazuh_cluster_status" "this" {}
data "wazuh_manager_status" "worker" { node_id = "worker01" }
data "wazuh_manager_info" "worker" { node_id = "worker01" }
data "wazuh_manager_daemon_stats" "worker" { node_id = "worker01" }
data "wazuh_cluster_ruleset_sync" "this" {}

resource "wazuh_node_configuration" "worker" {
  node_id           = "worker01"
  configuration_xml = file(%q)
}

resource "wazuh_node_restart" "worker" {
  nodes_list = ["worker01"]
  triggers   = { config = sha1(wazuh_node_configuration.worker.configuration_xml) }
}

resource "wazuh_node_analysisd_reload" "all" {
  depends_on = [wazuh_node_restart.worker]
}
`, dir+"/worker01.conf")
	accSteps(t,
		resource.TestStep{Config: cfg, Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("data.wazuh_cluster_nodes.all", "names.#", "2"),
			resource.TestCheckResourceAttr("data.wazuh_cluster_status.this", "running", "true"),
			resource.TestCheckResourceAttr("data.wazuh_cluster_status.this", "local_node_type", "master"),
			resource.TestCheckResourceAttr("data.wazuh_manager_status.worker", "all_running", "true"),
			resource.TestCheckResourceAttr("data.wazuh_manager_info.worker", "type", "server"),
			resource.TestCheckResourceAttr("wazuh_node_restart.worker", "total_affected", "1"),
		)},
		resource.TestStep{Config: cfg, ConfigPlanChecks: emptyPlan()},
		resource.TestStep{
			Config: cfg, ResourceName: "wazuh_node_configuration.worker", ImportState: true, ImportStateId: "worker01",
			ImportStateVerify: true, ImportStateVerifyIgnore: []string{"configuration_xml"},
		},
	)
}

// TestAccModern: an ephemeral token feeding a write-only password, an action
// restarting the manager and waiting for it, and JSON data sources.
func TestAccModern(t *testing.T) {
	accPreCheck(t)
	wazuh5 := accMajor(t) >= 5
	restart := `action "wazuh_manager_restart" "apply" {
  config {}
}`
	if wazuh5 {
		restart = `action "wazuh_cluster_reload" "apply" {
  config {}
}`
	}
	actionName := "wazuh_manager_restart"
	if wazuh5 {
		actionName = "wazuh_cluster_reload"
	}
	cfg := accProvider + restart + fmt.Sprintf(`
ephemeral "wazuh_api_token" "this" {}

resource "wazuh_user" "u" {
  username            = %q
  password_wo         = "Tf-Acc-Wo-Passw0rd!2026"
  password_wo_version = 1
}

resource "terraform_data" "trigger" {
  input = "restart"
  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.%s.apply]
    }
  }
}

data "wazuh_mitre" "techniques" {
  type  = "tactics"
  query = { limit = "5" }
}
data "wazuh_agents_summary" "this" {
  depends_on = [terraform_data.trigger]
}
data "wazuh_current_user" "me" {}
data "wazuh_manager_status" "after" {
  depends_on = [terraform_data.trigger]
}
`, accName("tfaccwo"), actionName)
	checks := []resource.TestCheckFunc{
		resource.TestCheckNoResourceAttr("wazuh_user.u", "password"),
		resource.TestCheckResourceAttr("data.wazuh_mitre.techniques", "total", "5"),
		resource.TestCheckResourceAttrSet("data.wazuh_agents_summary.this", "total"),
		resource.TestCheckResourceAttrSet("data.wazuh_current_user.me", "username"),
		resource.TestCheckResourceAttr("data.wazuh_manager_status.after", "all_running", "true"),
	}
	if !wazuh5 {
		cfg += `data "wazuh_syscollector" "manager_os" {
  agent_id = "000"
  type     = "os"
}
`
		checks = append(checks, resource.TestCheckResourceAttr("data.wazuh_syscollector.manager_os", "total", "1"))
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { accPreCheck(t) },
		TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_14_0)},
		ProtoV5ProviderFactories: testProtoV5Factories,
		Steps:                    []resource.TestStep{{Config: cfg, Check: resource.ComposeAggregateTestCheckFunc(checks...)}},
	})
}
