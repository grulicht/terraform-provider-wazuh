package internal

import (
	"testing"
)

// Upgrade tests: state written by v1.0.0 (SDKv2) against fakeWazuh plans no
// change with this build. They install v1.0.0 from the registry, or from the
// mirror TF_CLI_CONFIG_FILE points at (scripts/tf-test-mirror.sh).

func TestUpgradeFromV100(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"group": `resource "wazuh_group" "g" { group_id = "linux" }`,
		"group_configuration": `
resource "wazuh_group" "g" { group_id = "web" }
resource "wazuh_group_configuration" "c" {
  group_id          = wazuh_group.g.group_id
  configuration_xml = "<agent_config>\n<localfile>\n<log_format>syslog</log_format>\n<location>/var/log/syslog</location>\n</localfile>\n</agent_config>\n"
}`,
		"agent": `
resource "wazuh_agent" "a" { name = "web-01" }
resource "wazuh_agent" "b" {
  name             = "web-02"
  agent_id         = "050"
  ip               = "10.0.0.2"
  key              = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  purge_on_destroy = true
}`,
		"agent_group": `
resource "wazuh_group" "g" { group_id = "db" }
resource "wazuh_agent" "a" { name = "db-01" }
resource "wazuh_agent" "b" { name = "db-02" }
resource "wazuh_agent_group" "one" {
  agent_id = wazuh_agent.a.id
  group_id = wazuh_group.g.group_id
}
resource "wazuh_agent_group" "many" {
  agents_list        = [wazuh_agent.b.id]
  group_id           = wazuh_group.g.group_id
  force_single_group = true
}`,
		"user_role": `
resource "wazuh_user" "u" {
  username = "terraform"
  password = "Sup3r-Secret!Pass"
}
resource "wazuh_role" "r" { name = "ops" }
resource "wazuh_role_user" "ru" {
  user_id  = wazuh_user.u.id
  role_ids = [wazuh_role.r.id]
}`,
		"policy_rule": `
resource "wazuh_role" "r" { name = "readers" }
resource "wazuh_policy" "p" {
  name   = "read-agents"
  policy = jsonencode({ actions = ["agent:read"], resources = ["agent:id:*"], effect = "allow" })
}
resource "wazuh_security_rule" "s" {
  name = "ldap-readers"
  rule = jsonencode({ FIND = { "r'^auth[a-zA-Z]+$'" = ["readers"] } })
}
resource "wazuh_policy_role" "pr" {
  role_id    = wazuh_role.r.id
  policy_ids = [tonumber(wazuh_policy.p.id)]
  position   = 0
}
resource "wazuh_security_rule_role" "sr" {
  role_id  = wazuh_role.r.id
  rule_ids = [tonumber(wazuh_security_rule.s.id)]
}`,
		"security_config": `resource "wazuh_security_config" "c" { auth_token_exp_timeout = 1800 }`,
		"ruleset": `
resource "wazuh_rule" "r" {
  filename = "local_rules.xml"
  content  = "<group name=\"local\">\n<rule id=\"100001\" level=\"5\">\n<match>x</match>\n</rule>\n</group>\n"
}
resource "wazuh_decoder" "d" {
  filename = "local_decoder.xml"
  content  = "<decoder name=\"x\"><prematch>x</prematch></decoder>\n"
}
resource "wazuh_cdb_list" "l" {
  filename  = "blocked-ips"
  content   = "10.0.0.1:\n"
  overwrite = false
}`,
		"configuration": `
resource "wazuh_manager_configuration" "m" {
  configuration_xml = "<ossec_config>\n<global>\n<logall>no</logall>\n</global>\n</ossec_config>\n"
}
resource "wazuh_node_configuration" "n" {
  node_id           = "node01"
  configuration_xml = "<ossec_config>\n<global>\n<logall>no</logall>\n</global>\n</ossec_config>\n"
}`,
		"agent_actions": `
resource "wazuh_agent_restart" "all" {}
resource "wazuh_agent_restart" "some" { agents_list = ["001", "002"] }
resource "wazuh_agent_restart_group" "g" { group_id = "default" }
resource "wazuh_agent_reconnect" "r" { agents_list = ["001"] }
resource "wazuh_agent_node_restart" "n" { node_id = "node01" }
resource "wazuh_agent_upgrade" "u" { agents_list = ["001"] }
resource "wazuh_agent_upgrade" "u2" {
  agents_list     = ["001"]
  upgrade_version = "4.14.1"
  force           = true
  use_http        = false
}
resource "wazuh_agent_upgrade_custom" "c" {
  agents_list = ["001"]
  file_path   = "/var/ossec/var/upgrade/wazuh_agent.wpk"
}`,
		"manager_actions": `
resource "wazuh_manager_restart" "m" {}
resource "wazuh_node_restart" "n" {}
resource "wazuh_node_analysisd_reload" "a" { nodes_list = ["node01"] }
resource "wazuh_event" "e" { events = ["test event"] }
resource "wazuh_active_response" "ar" {
  command     = "!restart-wazuh"
  agents_list = ["001"]
}
resource "wazuh_logtest" "l" {
  log_format = "syslog"
  location   = "logtest"
  event      = "Jun 24 11:54:19 Master systemd[2099]: Started Wazuh."
}
resource "wazuh_rootcheck" "r" { agent_id = "001" }
resource "wazuh_syscheck" "s" { agent_id = "001" }`,
	}
	// v1.0.0 plans changes right after its own apply for these.
	v1Drifts := map[string]bool{"group_configuration": true, "agent": true, "agent_group": true, "configuration": true}
	for name, config := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := NewMockServer(t)
			newFakeWazuh(m)
			upgradeTest(t, m, config, v1Drifts[name])
		})
	}
}
