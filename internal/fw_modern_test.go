package internal

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"
)

// Tests of the newer Terraform features: actions (1.14+), ephemeral
// resources (1.10+) and write-only attributes (1.11+).

type skipOnOpenTofu struct{ feature string }

func (s skipOnOpenTofu) CheckTerraformVersion(_ context.Context, _ tfversion.CheckTerraformVersionRequest, resp *tfversion.CheckTerraformVersionResponse) {
	if cliIsOpenTofu() {
		resp.Skip = "OpenTofu does not support " + s.feature
	}
}

// actionConfig invokes an action once, from the after_create trigger of a
// terraform_data resource.
func actionConfig(m *MockServer, typ, body string) string {
	return mockProviderConfig(m) + fmt.Sprintf(`
action %[1]q "this" {
  config {
%[2]s
  }
}

resource "terraform_data" "trigger" {
  input = "go"
  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.%[1]s.this]
    }
  }
}
`, typ, body)
}

func TestActions(t *testing.T) {
	t.Parallel()
	cases := []struct {
		version, typ, body, want string
	}{
		{"4.14.11", "wazuh_agent_restart", `agents_list = ["001"]`, "PUT /agents/001/restart"},
		{"4.14.11", "wazuh_agent_upgrade", `agents_list = ["001", "002"]`, "PUT /agents/upgrade"},
		{"4.14.11", "wazuh_manager_restart", `wait_for_ready = false`, "PUT /manager/restart"},
		{"4.14.11", "wazuh_node_restart", `nodes_list = ["node01"]`, "PUT /cluster/restart"},
		{"5.0.0", "wazuh_cluster_reload", ``, "PUT /cluster/reload"},
		{"5.0.0", "wazuh_agent_vulnerability_scan", ``, "PUT /agents/scan/vulnerability"},
		{"5.0.0", "wazuh_enrollment_tokens_purge", `status = "all"`, "DELETE /agents/enrollment-tokens"},
		{"4.14.11", "wazuh_api_tokens_revoke", ``, "PUT /security/user/revoke"},
	}
	for _, c := range cases {
		t.Run(c.typ, func(t *testing.T) {
			t.Parallel()
			m := NewMockServer(t)
			m.SetVersion(c.version)
			newFakeWazuh(m)
			resource.UnitTest(t, resource.TestCase{
				TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_14_0), skipOnOpenTofu{"actions"}},
				ProtoV5ProviderFactories: testProtoV5Factories,
				Steps: []resource.TestStep{{
					Config: actionConfig(m, c.typ, c.body),
					Check: func(*terraform.State) error {
						for _, r := range m.Requests() {
							if r.Method+" "+r.Path == c.want {
								return nil
							}
						}
						return fmt.Errorf("%s not sent: %v", c.want, paths(m))
					},
				}},
			})
		})
	}
}

// TestAction_VersionGate: an action of an API Wazuh 5.0 removed fails there.
func TestAction_VersionGate(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	m.SetVersion("5.0.0")
	resource.UnitTest(t, resource.TestCase{
		TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_14_0), skipOnOpenTofu{"actions"}},
		ProtoV5ProviderFactories: testProtoV5Factories,
		Steps: []resource.TestStep{{
			Config:      actionConfig(m, "wazuh_manager_restart", ``),
			ExpectError: regexp.MustCompile(`wazuh_manager_restart requires Wazuh 4.x`),
		}},
	})
}

// TestEphemeralAndWriteOnly: an ephemeral API token (run_as) and an
// ephemeral agent key feed write-only arguments, which reach the API and
// stay out of the state.
func TestEphemeralAndWriteOnly(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	f := newFakeWazuh(m)
	f.agents["007"] = &fakeAgent{ID: "007", Name: "source", IP: "any", Key: "abcdef0123456789", Groups: []string{"default"}}
	cfg := mockProviderConfig(m) + `
ephemeral "wazuh_api_token" "run_as" {
  auth_context = jsonencode({ department = "security" })
}
ephemeral "wazuh_agent_key" "source" {
  agent_id = "007"
}
resource "wazuh_user" "u" {
  username            = "ephemeral"
  password_wo         = ephemeral.wazuh_api_token.run_as.token
  password_wo_version = 1
}
resource "wazuh_agent" "copy" {
  name           = "copy"
  key_wo         = ephemeral.wazuh_agent_key.source.key
  key_wo_version = 1
}
`
	resource.UnitTest(t, resource.TestCase{
		TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_11_0)},
		ProtoV5ProviderFactories: testProtoV5Factories,
		Steps: []resource.TestStep{
			{Config: cfg, Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckNoResourceAttr("wazuh_user.u", "password"),
				resource.TestCheckNoResourceAttr("wazuh_user.u", "password_wo"),
				resource.TestCheckNoResourceAttr("wazuh_agent.copy", "key"),
				func(*terraform.State) error {
					runAs := m.FindRequest("POST", authenticatePath+"/run_as")
					if runAs == nil || string(runAs.Body) != `{"department":"security"}` {
						return fmt.Errorf("run_as login: %+v", runAs)
					}
					for _, u := range f.users {
						if u.Password != "token-1" {
							return fmt.Errorf("password_wo not sent: %q", u.Password)
						}
					}
					for id, a := range f.agents {
						if id != "007" && a.Key != "abcdef0123456789" {
							return fmt.Errorf("key_wo not sent: %q", a.Key)
						}
					}
					return nil
				},
			)},
			{Config: cfg, ConfigPlanChecks: emptyPlan()},
		},
	})
}

// TestWaitForReady: a restart waits until the daemons run again.
func TestWaitForReady(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	newFakeWazuh(m)
	var calls atomic.Int32
	m.On("GET", "/cluster/node01/status", func(w http.ResponseWriter, r *http.Request) {
		state := "running"
		if calls.Add(1) <= 2 {
			state = "restarting"
		}
		RespondItems(map[string]any{"wazuh-analysisd": state, "wazuh-maild": "stopped"})(w, r)
	})
	unitSteps(t, resource.TestStep{
		Config: mockProviderConfig(m) + `resource "wazuh_node_restart" "r" { nodes_list = ["node01"] }`,
		Check: func(*terraform.State) error {
			if n := calls.Load(); n < 4 {
				return fmt.Errorf("status polled %d times, want at least 4 (2 restarting, 2 running)", n)
			}
			return nil
		},
	})
}
