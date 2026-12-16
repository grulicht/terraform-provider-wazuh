package internal

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// Lifecycle tests: real Terraform against fakeWazuh. Each creates the
// resource, plans again (nothing may change), updates it where it can be
// updated, imports it, checks drift detection where the API allows it and
// destroys it.

func unitSteps(t *testing.T, steps ...resource.TestStep) {
	t.Helper()
	for i := range steps {
		if steps[i].ProtoV5ProviderFactories == nil && steps[i].ExternalProviders == nil {
			steps[i].ProtoV5ProviderFactories = testProtoV5Factories
		}
	}
	resource.Test(t, resource.TestCase{IsUnitTest: true, Steps: steps})
}

func emptyPlan() resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}
}

func TestGroupResource_Lifecycle(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	f := newFakeWazuh(m)
	cfg := mockProviderConfig(m) + `resource "wazuh_group" "g" { group_id = "linux" }`
	unitSteps(t,
		resource.TestStep{Config: cfg, Check: resource.ComposeTestCheckFunc(
			resource.TestCheckResourceAttr("wazuh_group.g", "id", "linux"),
		)},
		resource.TestStep{Config: cfg, ConfigPlanChecks: emptyPlan()},
		resource.TestStep{ResourceName: "wazuh_group.g", ImportState: true, ImportStateId: "linux", ImportStateVerify: true, Config: cfg},
		// Deleted outside Terraform: planned again.
		resource.TestStep{
			PreConfig: func() { f.mu.Lock(); delete(f.groups, "linux"); f.mu.Unlock() },
			Config:    cfg, PlanOnly: true, ExpectNonEmptyPlan: true,
		},
	)
	if _, exists := f.groups["linux"]; exists {
		t.Fatal("the group survived destroy")
	}
}

func TestGroupResource_InvalidName(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	unitSteps(t, resource.TestStep{
		Config:      mockProviderConfig(m) + `resource "wazuh_group" "g" { group_id = "bad name" }`,
		ExpectError: regexp.MustCompile(`may contain letters`),
	})
}

func TestGroupConfigurationResource_Lifecycle(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	f := newFakeWazuh(m)
	conf := func(level string) string {
		return mockProviderConfig(m) + fmt.Sprintf(`
resource "wazuh_group" "g" { group_id = "web" }
resource "wazuh_group_configuration" "c" {
  group_id          = wazuh_group.g.group_id
  configuration_xml = <<-EOT
<agent_config>
<localfile>
<log_format>%s</log_format>
<location>/var/log/syslog</location>
</localfile>
</agent_config>
EOT
}`, level)
	}
	unitSteps(t,
		// Wazuh re-indents the file it stores: no change is planned.
		resource.TestStep{Config: conf("syslog")},
		resource.TestStep{Config: conf("syslog"), ConfigPlanChecks: emptyPlan()},
		resource.TestStep{Config: conf("json"), Check: func(*terraform.State) error {
			if !regexp.MustCompile(`json`).MatchString(f.groups["web"]) {
				return fmt.Errorf("agent.conf not updated: %s", f.groups["web"])
			}
			return nil
		}},
		resource.TestStep{
			Config: conf("json"), ResourceName: "wazuh_group_configuration.c", ImportState: true, ImportStateId: "web",
			ImportStateVerify: true, ImportStateVerifyIgnore: []string{"configuration_xml"},
		},
		// Changed outside Terraform: planned again.
		resource.TestStep{
			PreConfig: func() { f.mu.Lock(); f.groups["web"] = "<agent_config/>"; f.mu.Unlock() },
			Config:    conf("json"), PlanOnly: true, ExpectNonEmptyPlan: true,
		},
	)
}

func TestAgentResource_Lifecycle(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	f := newFakeWazuh(m)
	cfg := mockProviderConfig(m) + `resource "wazuh_agent" "a" {
  name = "web-01"
  ip   = "10.0.0.5"
}`
	unitSteps(t,
		resource.TestStep{Config: cfg, Check: resource.ComposeTestCheckFunc(
			resource.TestCheckResourceAttr("wazuh_agent.a", "id", "001"),
			resource.TestCheckResourceAttr("wazuh_agent.a", "agent_id", "001"),
			resource.TestCheckResourceAttr("wazuh_agent.a", "key", "generated-key-001"),
			resource.TestCheckResourceAttr("wazuh_agent.a", "status", "never_connected"),
			resource.TestCheckResourceAttr("wazuh_agent.a", "purge_on_destroy", "false"),
		)},
		resource.TestStep{Config: cfg, ConfigPlanChecks: emptyPlan()},
		// Import reads the key with GET /agents/{id}/key.
		resource.TestStep{Config: cfg, ResourceName: "wazuh_agent.a", ImportState: true, ImportStateId: "001", ImportStateVerify: true},
		resource.TestStep{
			PreConfig: func() { f.mu.Lock(); delete(f.agents, "001"); f.mu.Unlock() },
			Config:    cfg, PlanOnly: true, ExpectNonEmptyPlan: true,
		},
	)
}

func TestUserRoleResources_Lifecycle(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	f := newFakeWazuh(m)
	conf := func(roleName string, runAs bool, roles string) string {
		return mockProviderConfig(m) + fmt.Sprintf(`
resource "wazuh_user" "u" {
  username     = "terraform"
  password     = "Sup3r-Secret!Pass"
  allow_run_as = %t
}
resource "wazuh_role" "r1" { name = %q }
resource "wazuh_role" "r2" { name = "auditor" }
resource "wazuh_role_user" "ru" {
  user_id  = wazuh_user.u.id
  role_ids = [%s]
}`, runAs, roleName, roles)
	}
	unitSteps(t,
		resource.TestStep{Config: conf("ops", false, "wazuh_role.r1.id"), Check: resource.ComposeTestCheckFunc(
			resource.TestCheckResourceAttrPair("wazuh_user.u", "id", "wazuh_user.u", "user_id"),
			resource.TestCheckResourceAttr("wazuh_user.u", "allow_run_as", "false"),
			resource.TestCheckResourceAttr("wazuh_role_user.ru", "role_ids.#", "1"),
		)},
		resource.TestStep{Config: conf("ops", false, "wazuh_role.r1.id"), ConfigPlanChecks: emptyPlan()},
		// Rename the role, enable run_as, add a role in place.
		resource.TestStep{Config: conf("operators", true, "wazuh_role.r1.id, wazuh_role.r2.id"), Check: resource.ComposeTestCheckFunc(
			resource.TestCheckResourceAttr("wazuh_role.r1", "name", "operators"),
			resource.TestCheckResourceAttr("wazuh_user.u", "allow_run_as", "true"),
			resource.TestCheckResourceAttr("wazuh_role_user.ru", "role_ids.#", "2"),
			func(*terraform.State) error {
				for _, u := range f.users {
					if len(u.Links) != 2 || !u.AllowRunAs {
						return fmt.Errorf("user not updated: %+v", u)
					}
				}
				return nil
			},
		)},
		resource.TestStep{Config: conf("operators", true, "wazuh_role.r1.id, wazuh_role.r2.id"), ConfigPlanChecks: emptyPlan()},
		resource.TestStep{
			Config: conf("operators", true, "wazuh_role.r1.id, wazuh_role.r2.id"), ResourceName: "wazuh_user.u",
			ImportState: true, ImportStateIdFunc: attrOf("wazuh_user.u", "id"), ImportStateVerify: true, ImportStateVerifyIgnore: []string{"password"},
		},
		resource.TestStep{
			Config: conf("operators", true, "wazuh_role.r1.id, wazuh_role.r2.id"), ResourceName: "wazuh_role.r1",
			ImportState: true, ImportStateIdFunc: attrOf("wazuh_role.r1", "id"), ImportStateVerify: true,
		},
		resource.TestStep{
			Config: conf("operators", true, "wazuh_role.r1.id, wazuh_role.r2.id"), ResourceName: "wazuh_role_user.ru",
			ImportState: true, ImportStateIdFunc: func(s *terraform.State) (string, error) {
				rs := s.RootModule().Resources["wazuh_role_user.ru"].Primary
				return rs.Attributes["user_id"] + ":" + rs.Attributes["role_ids.0"] + "," + rs.Attributes["role_ids.1"], nil
			}, ImportStateVerify: true, ImportStateVerifyIgnore: []string{"message", "total_affected", "total_failed", "error_code", "timestamp"},
		},
		// A role removed outside Terraform is assigned again.
		resource.TestStep{
			PreConfig: func() {
				f.mu.Lock()
				for _, u := range f.users {
					u.Links = u.Links[:1]
				}
				f.mu.Unlock()
			},
			Config: conf("operators", true, "wazuh_role.r1.id, wazuh_role.r2.id"), PlanOnly: true, ExpectNonEmptyPlan: true,
		},
	)
	if len(f.users) != 0 || len(f.roles) != 0 {
		t.Fatalf("destroy left users %v roles %v", f.users, f.roles)
	}
}

func attrOf(name, attr string) resource.ImportStateIdFunc {
	return func(s *terraform.State) (string, error) {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return "", fmt.Errorf("%s not in state", name)
		}
		return rs.Primary.Attributes[attr], nil
	}
}

func TestPolicySecurityRuleResources_Lifecycle(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	f := newFakeWazuh(m)
	conf := func(effect string) string {
		return mockProviderConfig(m) + fmt.Sprintf(`
resource "wazuh_role" "r" { name = "readers" }
resource "wazuh_policy" "p" {
  name   = "read-agents"
  policy = jsonencode({ actions = ["agent:read"], resources = ["agent:id:*"], effect = %q })
}
resource "wazuh_security_rule" "s" {
  name = "ldap-readers"
  rule = jsonencode({ FIND = { "r'^auth[a-zA-Z]+$'" = ["readers"] } })
}
resource "wazuh_policy_role" "pr" {
  role_id    = wazuh_role.r.id
  policy_ids = [tonumber(wazuh_policy.p.id)]
}
resource "wazuh_security_rule_role" "sr" {
  role_id  = wazuh_role.r.id
  rule_ids = [tonumber(wazuh_security_rule.s.id)]
}`, effect)
	}
	unitSteps(t,
		resource.TestStep{Config: conf("allow")},
		// The API answers the documents with other key order and spacing.
		resource.TestStep{Config: conf("allow"), ConfigPlanChecks: emptyPlan()},
		resource.TestStep{Config: conf("deny"), Check: func(*terraform.State) error {
			for _, p := range f.policies {
				if p.Body.(map[string]any)["effect"] != "deny" {
					return fmt.Errorf("policy not updated: %v", p.Body)
				}
			}
			return nil
		}},
		resource.TestStep{Config: conf("deny"), ConfigPlanChecks: emptyPlan()},
		resource.TestStep{
			Config: conf("deny"), ResourceName: "wazuh_policy.p", ImportState: true,
			ImportStateIdFunc: attrOf("wazuh_policy.p", "id"), ImportStateVerify: true,
		},
		resource.TestStep{
			Config: conf("deny"), ResourceName: "wazuh_policy_role.pr", ImportState: true,
			ImportStateIdFunc: func(s *terraform.State) (string, error) {
				rs := s.RootModule().Resources["wazuh_policy_role.pr"].Primary
				return rs.Attributes["role_id"] + ":" + rs.Attributes["policy_ids.0"], nil
			}, ImportStateVerify: true, ImportStateVerifyIgnore: []string{"message", "total_affected", "total_failed", "error_code", "timestamp"},
		},
		// A policy unlinked outside Terraform is linked again.
		resource.TestStep{
			PreConfig: func() {
				f.mu.Lock()
				for _, r := range f.roles {
					r.Links = nil
				}
				f.mu.Unlock()
			},
			Config: conf("deny"), PlanOnly: true, ExpectNonEmptyPlan: true,
		},
	)
}

func TestSecurityConfigResource_Lifecycle(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	f := newFakeWazuh(m)
	conf := func(timeout int) string {
		return mockProviderConfig(m) + fmt.Sprintf(`resource "wazuh_security_config" "c" { auth_token_exp_timeout = %d }`, timeout)
	}
	unitSteps(t,
		resource.TestStep{Config: conf(1800), Check: resource.ComposeTestCheckFunc(
			resource.TestCheckResourceAttr("wazuh_security_config.c", "auth_token_exp_timeout", "1800"),
			resource.TestCheckResourceAttr("wazuh_security_config.c", "rbac_mode", "white"),
		)},
		resource.TestStep{Config: conf(1800), ConfigPlanChecks: emptyPlan()},
		resource.TestStep{Config: conf(3600)},
		resource.TestStep{Config: conf(3600), ResourceName: "wazuh_security_config.c", ImportState: true, ImportStateId: "security_config", ImportStateVerify: true},
		resource.TestStep{Config: conf(3600), ConfigPlanChecks: emptyPlan()},
	)
	if f.config["auth_token_exp_timeout"] != 900 {
		t.Fatalf("destroy did not restore the defaults: %v", f.config)
	}
}

func TestAgentGroupResource_Lifecycle(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	f := newFakeWazuh(m)
	cfg := mockProviderConfig(m) + `
resource "wazuh_group" "g" { group_id = "db" }
resource "wazuh_agent" "a" { name = "db-01" }
resource "wazuh_agent_group" "ag" {
  agent_id = wazuh_agent.a.id
  group_id = wazuh_group.g.group_id
}`
	unitSteps(t,
		resource.TestStep{Config: cfg, Check: resource.TestCheckResourceAttr("wazuh_agent_group.ag", "id", "001-db")},
		resource.TestStep{Config: cfg, ConfigPlanChecks: emptyPlan()},
		resource.TestStep{
			Config: cfg, ResourceName: "wazuh_agent_group.ag", ImportState: true, ImportStateId: "001:db", ImportStateVerify: true,
			ImportStateVerifyIgnore: []string{"message", "total_affected", "total_failed", "error_code", "timestamp"},
		},
		resource.TestStep{
			PreConfig: func() { f.mu.Lock(); f.agents["001"].Groups = []string{"default"}; f.mu.Unlock() },
			Config:    cfg, PlanOnly: true, ExpectNonEmptyPlan: true,
		},
	)
}

func TestRulesetFileResources_Lifecycle(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	f := newFakeWazuh(m)
	conf := func(level int) string {
		return mockProviderConfig(m) + fmt.Sprintf(`
resource "wazuh_rule" "r" {
  filename = "local_rules.xml"
  content  = "<group name=\"local\">\n<rule id=\"100001\" level=\"%d\">\n<match>x</match>\n</rule>\n</group>\n"
}
resource "wazuh_decoder" "d" {
  filename = "local_decoder.xml"
  content  = "<decoder name=\"x\"><prematch>x</prematch></decoder>\n"
}
resource "wazuh_cdb_list" "l" {
  filename = "blocked-ips"
  content  = "10.0.0.1:\n10.0.0.2:\n"
}`, level)
	}
	unitSteps(t,
		resource.TestStep{Config: conf(5)},
		resource.TestStep{Config: conf(5), ConfigPlanChecks: emptyPlan()},
		resource.TestStep{Config: conf(7), Check: func(*terraform.State) error {
			if !regexp.MustCompile(`level="7"`).MatchString(f.files["rules//local_rules.xml"]) {
				return fmt.Errorf("rules file not updated: %q", f.files["rules//local_rules.xml"])
			}
			return nil
		}},
		resource.TestStep{Config: conf(7), ResourceName: "wazuh_rule.r", ImportState: true, ImportStateId: "local_rules.xml", ImportStateVerify: true},
		resource.TestStep{Config: conf(7), ResourceName: "wazuh_cdb_list.l", ImportState: true, ImportStateId: "blocked-ips", ImportStateVerify: true},
		// Deleted outside Terraform (Wazuh answers 200 with error 1415).
		resource.TestStep{
			PreConfig: func() { f.mu.Lock(); delete(f.files, "lists//blocked-ips"); f.mu.Unlock() },
			Config:    conf(7), PlanOnly: true, ExpectNonEmptyPlan: true,
		},
	)
	if len(f.files) != 0 {
		t.Fatalf("destroy left files: %v", f.files)
	}
}

func TestConfigurationResources_Lifecycle(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	f := newFakeWazuh(m)
	conf := func(v string) string {
		return mockProviderConfig(m) + fmt.Sprintf(`
resource "wazuh_manager_configuration" "m" {
  configuration_xml = "<ossec_config>\n<global>\n<logall>%[1]s</logall>\n</global>\n</ossec_config>\n"
}
resource "wazuh_node_configuration" "n" {
  node_id           = "node01"
  configuration_xml = "<ossec_config>\n<global>\n<logall>%[1]s</logall>\n</global>\n</ossec_config>\n"
}`, v)
	}
	unitSteps(t,
		resource.TestStep{Config: conf("no"), Check: resource.TestCheckResourceAttr("wazuh_manager_configuration.m", "id", "manager")},
		resource.TestStep{Config: conf("no"), ConfigPlanChecks: emptyPlan()},
		resource.TestStep{Config: conf("yes")},
		resource.TestStep{Config: conf("yes"), ConfigPlanChecks: emptyPlan()},
		resource.TestStep{Config: conf("yes"), ResourceName: "wazuh_node_configuration.n", ImportState: true, ImportStateId: "node01", ImportStateVerify: true, ImportStateVerifyIgnore: []string{"configuration_xml"}},
		resource.TestStep{
			PreConfig: func() { f.mu.Lock(); f.managerConf = "<ossec_config/>"; f.mu.Unlock() },
			Config:    conf("yes"), PlanOnly: true, ExpectNonEmptyPlan: true,
		},
	)
}
