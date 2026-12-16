package internal

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// TestJSONDataSources reads every JSON data source and checks the request it
// sent.
func TestJSONDataSources(t *testing.T) {
	t.Parallel()
	cases := []struct {
		version, config, wantPath string
	}{
		{"4.14.11", `data "wazuh_sca" "x" { agent_id = "001" }`, "/sca/001"},
		{"4.14.11", `data "wazuh_sca" "x" { agent_id = "001"  policy_id = "cis_ubuntu" }`, "/sca/001/checks/cis_ubuntu"},
		{"4.14.11", `data "wazuh_ciscat_results" "x" { agent_id = "001" }`, "/ciscat/001/results"},
		{"4.14.11", `data "wazuh_ciscat_results" "x" {}`, "/experimental/ciscat/results"},
		{"4.14.11", `data "wazuh_scan_findings" "x" { scan = "rootcheck"  agent_id = "001"  view = "last_scan" }`, "/rootcheck/001/last_scan"},
		{"4.14.11", `data "wazuh_scan_findings" "x" { scan = "syscheck"  agent_id = "001"  view = "last_scan" }`, "/syscheck/001/last_scan"},
		{"4.14.11", `data "wazuh_agent_configuration" "x" { agent_id = "001"  component = "logcollector"  configuration = "localfile" }`, "/agents/001/config/logcollector/localfile"},
		{"4.14.11", `data "wazuh_agent_stats" "x" { agent_id = "001" }`, "/agents/001/daemons/stats"},
		{"4.14.11", `data "wazuh_agent_stats" "x" { agent_id = "001"  component = "logcollector" }`, "/agents/001/stats/logcollector"},
		{"4.14.11", `data "wazuh_agent_group_sync" "x" { agent_id = "001" }`, "/agents/001/group/is_sync"},
		{"5.0.0", `data "wazuh_agents_distinct" "x" { fields = "version" }`, "/agents/stats/distinct"},
		{"4.14.11", `data "wazuh_agent_upgrade_results" "x" { agents_list = "001" }`, "/agents/upgrade_result"},
		{"4.14.11", `data "wazuh_tasks" "x" {}`, "/tasks/status"},
		{"5.0.0", `data "wazuh_group_files" "x" { group_id = "default" }`, "/groups/default/files"},
		{"4.14.11", `data "wazuh_manager_logs" "x" {}`, "/manager/logs"},
		{"4.14.11", `data "wazuh_manager_logs" "x" { view = "summary" }`, "/manager/logs/summary"},
		{"5.0.0", `data "wazuh_manager_logs" "x" {}`, "/cluster/node01/logs"},
		{"5.0.0", `data "wazuh_manager_logs" "x" { node_id = "node02"  view = "summary" }`, "/cluster/node02/logs/summary"},
		{"4.14.11", `data "wazuh_manager_stats" "x" {}`, "/manager/stats"},
		{"4.14.11", `data "wazuh_manager_stats" "x" { type = "hourly" }`, "/manager/stats/hourly"},
		{"4.14.11", `data "wazuh_manager_stats" "x" { type = "weekly" }`, "/manager/stats/weekly"},
		{"4.14.11", `data "wazuh_manager_stats" "x" { type = "analysisd" }`, "/manager/stats/analysisd"},
		{"4.14.11", `data "wazuh_manager_stats" "x" { type = "remoted" }`, "/manager/stats/remoted"},
		{"4.14.11", `data "wazuh_manager_stats" "x" { node_id = "node01" }`, "/cluster/node01/stats"},
		{"4.14.11", `data "wazuh_manager_stats" "x" { node_id = "node01"  type = "hourly" }`, "/cluster/node01/stats/hourly"},
		{"4.14.11", `data "wazuh_manager_stats" "x" { node_id = "node01"  type = "weekly" }`, "/cluster/node01/stats/weekly"},
		{"4.14.11", `data "wazuh_manager_stats" "x" { node_id = "node01"  type = "analysisd" }`, "/cluster/node01/stats/analysisd"},
		{"4.14.11", `data "wazuh_manager_stats" "x" { node_id = "node01"  type = "remoted" }`, "/cluster/node01/stats/remoted"},
		{"4.14.11", `data "wazuh_manager_daemon_stats" "x" {}`, "/manager/daemons/stats"},
		{"5.0.0", `data "wazuh_manager_daemon_stats" "x" {}`, "/cluster/node01/daemons/stats"},
		{"4.14.11", `data "wazuh_manager_component_configuration" "x" { component = "analysis"  configuration = "global" }`, "/manager/configuration/analysis/global"},
		{"5.0.0", `data "wazuh_manager_component_configuration" "x" { node_id = "node01"  component = "analysis"  configuration = "global" }`, "/cluster/node01/configuration/analysis/global"},
		{"4.14.11", `data "wazuh_api_configuration" "x" {}`, "/cluster/api/config"},
		{"4.14.11", `data "wazuh_cluster_ruleset_sync" "x" {}`, "/cluster/ruleset/synchronization"},
		{"5.0.0", `data "wazuh_node_remoted_tls" "x" {}`, "/cluster/node01/daemons/remoted/tls"},
		{"4.14.11", `data "wazuh_ruleset_files" "x" { kind = "rules" }`, "/rules/files"},
		{"4.14.11", `data "wazuh_ruleset_files" "x" { kind = "decoders" }`, "/decoders/files"},
		{"4.14.11", `data "wazuh_ruleset_files" "x" { kind = "lists" }`, "/lists/files"},
		{"4.14.11", `data "wazuh_rule_groups" "x" {}`, "/rules/groups"},
		{"4.14.11", `data "wazuh_rule_requirements" "x" { requirement = "pci_dss" }`, "/rules/requirement/pci_dss"},
		{"4.14.11", `data "wazuh_decoder_parents" "x" {}`, "/decoders/parents"},
		{"5.0.0", `data "wazuh_security_actions" "x" {}`, "/security/actions"},
		{"5.0.0", `data "wazuh_security_resources" "x" {}`, "/security/resources"},
	}
	for _, typ := range []string{"hardware", "os", "packages", "processes", "ports", "netaddr", "netiface", "netproto", "hotfixes", "services", "users", "groups", "browser_extensions"} {
		cases = append(cases, struct{ version, config, wantPath string }{"4.14.11", fmt.Sprintf(`data "wazuh_syscollector" "x" { type = %q  agent_id = "001" }`, typ), "/syscollector/001/" + typ})
	}
	for _, typ := range []string{"hardware", "os", "packages", "processes", "ports", "netaddr", "netiface", "netproto", "hotfixes"} {
		cases = append(cases, struct{ version, config, wantPath string }{"4.14.11", fmt.Sprintf(`data "wazuh_syscollector" "x" { type = %q }`, typ), "/experimental/syscollector/" + typ})
	}
	for _, typ := range []string{"techniques", "tactics", "groups", "mitigations", "software", "references", "metadata"} {
		cases = append(cases, struct{ version, config, wantPath string }{"5.0.0", fmt.Sprintf(`data "wazuh_mitre" "x" { type = %q }`, typ), "/mitre/" + typ})
	}
	for _, c := range cases {
		t.Run(c.wantPath+"_"+c.version, func(t *testing.T) {
			t.Parallel()
			m := NewMockServer(t)
			m.SetVersion(c.version)
			newFakeWazuh(m)
			config := strings.NewReplacer("{ ", "{\n", "  ", "\n", " }", "\n}").Replace(c.config)
			unitSteps(t, resource.TestStep{
				Config: mockProviderConfig(m) + config + "\n",
				Check: func(s *terraform.State) error {
					if m.FindRequest("GET", c.wantPath) == nil {
						return fmt.Errorf("GET %s not sent; requests: %v", c.wantPath, paths(m))
					}
					for name, rs := range s.RootModule().Resources {
						if rs.Primary.Attributes["result"] == "" || rs.Primary.Attributes["total"] == "" {
							return fmt.Errorf("%s has no result: %v", name, rs.Primary.Attributes)
						}
					}
					return nil
				},
			})
		})
	}
}

func paths(m *MockServer) []string {
	var out []string
	for _, r := range m.Requests() {
		out = append(out, r.Method+" "+r.Path)
	}
	return out
}

func TestJSONDataSource_Query(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	newFakeWazuh(m)
	unitSteps(t, resource.TestStep{
		Config: mockProviderConfig(m) + `
data "wazuh_mitre" "x" {
  type  = "techniques"
  query = { search = "T1110" }
}`,
		Check: func(*terraform.State) error {
			if q := m.FindRequest("GET", "/mitre/techniques").Query; !regexp.MustCompile(`search=T1110`).MatchString(q) {
				return fmt.Errorf("query not sent: %s", q)
			}
			return nil
		},
	})
}

func TestJSONDataSource_VersionGate(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	m.SetVersion("5.0.0")
	unitSteps(t, resource.TestStep{
		Config:      mockProviderConfig(m) + "data \"wazuh_syscollector\" \"x\" {\n type = \"os\"\n}\n",
		ExpectError: regexp.MustCompile(`data.wazuh_syscollector requires Wazuh 4.x`),
	})
}

func TestTypedManagerDataSources(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"4.14.11", "5.0.0"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			m := NewMockServer(t)
			m.SetVersion(version)
			newFakeWazuh(m)
			cfg := mockProviderConfig(m) + `
resource "wazuh_agent" "a" { name = "web-01" }
data "wazuh_manager_info" "m" {}
data "wazuh_manager_info" "n" { node_id = "node02" }
data "wazuh_manager_status" "m" {}
data "wazuh_manager_status" "n" { node_id = "node02" }
data "wazuh_cluster_status" "c" {}
data "wazuh_agents_summary" "s" {}
data "wazuh_current_user" "me" {}
data "wazuh_agents" "outdated" {
  outdated   = true
  depends_on = [wazuh_agent.a]
}
data "wazuh_agents" "no_group" {
  no_group   = true
  depends_on = [wazuh_agent.a]
}
`
			checks := []resource.TestCheckFunc{
				resource.TestCheckResourceAttr("data.wazuh_manager_status.m", "all_running", "true"),
				resource.TestCheckResourceAttr("data.wazuh_cluster_status.c", "local_node", "node01"),
				resource.TestCheckResourceAttr("data.wazuh_cluster_status.c", "name", "wazuh"),
				resource.TestCheckResourceAttrSet("data.wazuh_cluster_status.c", "healthcheck"),
				resource.TestCheckResourceAttr("data.wazuh_agents_summary.s", "never_connected", "3"),
				resource.TestCheckResourceAttr("data.wazuh_agents_summary.s", "configuration_not_synced", "2"),
				resource.TestCheckResourceAttr("data.wazuh_agents_summary.s", "operating_systems.#", "2"),
				resource.TestCheckResourceAttr("data.wazuh_current_user.me", "roles.0", "administrator"),
				resource.TestCheckResourceAttr("data.wazuh_agents.outdated", "ids.0", "001"),
				resource.TestCheckResourceAttr("data.wazuh_agents.no_group", "ids.0", "001"),
				resource.TestCheckResourceAttr("data.wazuh_manager_info.n", "type", "master"),
			}
			if version == "5.0.0" {
				checks = append(checks,
					resource.TestCheckResourceAttr("data.wazuh_manager_status.m", "daemons.wazuh-manager-analysisd", "running (not ready)"),
					resource.TestCheckResourceAttr("data.wazuh_manager_status.m", "ready", "false"),
				)
			}
			if version == "4.14.11" {
				cfg += "data \"wazuh_manager_version_check\" \"v\" {}\n"
				checks = append(checks,
					resource.TestCheckResourceAttr("data.wazuh_manager_status.m", "daemons.wazuh-analysisd", "running"),
					resource.TestCheckResourceAttr("data.wazuh_manager_info.m", "version", "v4.14.11"),
					resource.TestCheckResourceAttr("data.wazuh_manager_version_check.v", "latest_patch", "v4.14.11"),
					resource.TestCheckResourceAttr("data.wazuh_manager_version_check.v", "update_available", "true"),
				)
			} else {
				checks = append(checks, resource.TestCheckResourceAttr("data.wazuh_manager_info.m", "version", "v5.0.0"))
			}
			unitSteps(t, resource.TestStep{Config: cfg, Check: resource.ComposeAggregateTestCheckFunc(checks...)})
		})
	}
}

// TestConfigValidation_Standalone: a 4.x manager without cluster validates
// with GET /manager/configuration/validation.
func TestConfigValidation_Standalone(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	m.On("GET", "/cluster/configuration/validation", RespondJSON(200, failedEnvelope(3013, "Cluster is not running", "wazuh-manager")))
	newFakeWazuh(m)
	unitSteps(t, resource.TestStep{
		Config: mockProviderConfig(m) + `data "wazuh_config_validation" "v" {}`,
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("data.wazuh_config_validation.v", "valid", "true"),
			resource.TestCheckResourceAttr("data.wazuh_config_validation.v", "nodes.0.name", "wazuh-manager"),
		),
	})
}

func TestTokensActions(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	m.SetVersion("5.0.0")
	f := newFakeWazuh(m)
	unitSteps(t, resource.TestStep{
		PreConfig: func() { f.tokens["dead"] = map[string]any{"id": "dead", "revoked": true} },
		Config: mockProviderConfig(m) + `
resource "wazuh_enrollment_tokens_purge" "p" {}
resource "wazuh_api_tokens_revoke" "r" {}
`,
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("wazuh_enrollment_tokens_purge.p", "total_affected", "1"),
			resource.TestCheckResourceAttr("wazuh_enrollment_tokens_purge.p", "status", "dead"),
			resource.TestCheckResourceAttr("wazuh_api_tokens_revoke.r", "message", "User tokens were successfully revoked"),
		),
	})
}

// TestUpdatesAndSingleTargets covers the update and single-target paths:
// a password change, a security rule update, the reload of one agent and the
// analysisd reload of a standalone manager.
func TestUpdatesAndSingleTargets(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	f := newFakeWazuh(m)
	conf := func(password, definition string) string {
		return mockProviderConfig(m) + fmt.Sprintf(`
resource "wazuh_user" "u" {
  username = "rotate"
  password = %q
}
resource "wazuh_security_rule" "s" {
  name = "rule"
  rule = jsonencode({ MATCH = { definition = %q } })
}
resource "wazuh_manager_analysisd_reload" "r" {}
`, password, definition)
	}
	unitSteps(t,
		resource.TestStep{Config: conf("First-Passw0rd!", "a")},
		resource.TestStep{Config: conf("Second-Passw0rd!", "b"), Check: func(*terraform.State) error {
			for _, u := range f.users {
				if u.Password != "Second-Passw0rd!" {
					return fmt.Errorf("password not changed: %q", u.Password)
				}
			}
			if m.CountRequests("PUT", "/manager/analysisd/reload") != 1 {
				return fmt.Errorf("analysisd not reloaded")
			}
			return nil
		}},
	)

	m5 := NewMockServer(t)
	m5.SetVersion("5.0.0")
	newFakeWazuh(m5)
	unitSteps(t, resource.TestStep{
		Config: mockProviderConfig(m5) + `resource "wazuh_agent_reload" "one" { agents_list = ["001"] }`,
		Check: func(*terraform.State) error {
			if m5.CountRequests("PUT", "/agents/001/reload") != 1 {
				return fmt.Errorf("PUT /agents/001/reload not sent: %v", paths(m5))
			}
			return nil
		},
	})
}

// TestAPIConfiguration_Standalone: a 4.x manager without cluster reads the
// API configuration with GET /manager/api/config.
func TestAPIConfiguration_Standalone(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	m.On("GET", "/cluster/status", RespondJSON(200, map[string]any{"data": map[string]any{"enabled": "no", "running": "no"}, "error": 0}))
	newFakeWazuh(m)
	unitSteps(t, resource.TestStep{
		Config: mockProviderConfig(m) + `data "wazuh_api_configuration" "x" {}`,
		Check: func(*terraform.State) error {
			if m.FindRequest("GET", "/manager/api/config") == nil {
				return fmt.Errorf("GET /manager/api/config not sent: %v", paths(m))
			}
			return nil
		},
	})
}
