package internal

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/querycheck"
	"github.com/hashicorp/terraform-plugin-testing/querycheck/queryfilter"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"
)

type identityCase struct {
	typ, config, display, search string
}

var identityCases = []identityCase{
	{"wazuh_agent", `resource "wazuh_agent" "r" { name = "web-01" }`, "web-01", ""},
	{"wazuh_group", `resource "wazuh_group" "r" { group_id = "linux" }`, "linux", "lin"},
	{"wazuh_user", "resource \"wazuh_user\" \"r\" {\n username = \"automation\"\n password = \"Sup3r-Secret!Pass\"\n}", "automation", "auto"},
	{"wazuh_role", `resource "wazuh_role" "r" { name = "readers" }`, "readers", "read"},
	{"wazuh_policy", "resource \"wazuh_policy\" \"r\" {\n name = \"read\"\n policy = jsonencode({ actions = [\"agent:read\"], resources = [\"*:*:*\"], effect = \"allow\" })\n}", "read", "rea"},
	{"wazuh_security_rule", "resource \"wazuh_security_rule\" \"r\" {\n name = \"ldap\"\n rule = jsonencode({ MATCH = { definition = \"x\" } })\n}", "ldap", "lda"},
}

var anyID = knownvalue.StringRegexp(regexp.MustCompile(`^[a-z0-9_.-]+$`))

// TestResourceIdentity: the identity is recorded and an import block with the
// identity imports the object.
func TestResourceIdentity(t *testing.T) {
	t.Parallel()
	for _, c := range identityCases {
		t.Run(c.typ, func(t *testing.T) {
			t.Parallel()
			m := NewMockServer(t)
			newFakeWazuh(m)
			addr := c.typ + ".r"
			config := mockProviderConfig(m) + c.config
			ignore := []string{}
			if c.typ == "wazuh_user" {
				ignore = []string{"password"}
			}
			resource.UnitTest(t, resource.TestCase{
				ProtoV5ProviderFactories: testProtoV5Factories,
				TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_12_0), skipOnOpenTofu{"resource identity"}},
				Steps: []resource.TestStep{
					{
						Config: config,
						ConfigStateChecks: []statecheck.StateCheck{
							statecheck.ExpectIdentity(addr, map[string]knownvalue.Check{"id": anyID}),
							statecheck.ExpectIdentityValueMatchesState(addr, tfjsonpath.New("id")),
						},
					},
					{
						Config: config, ResourceName: addr, ImportState: true,
						ImportStateKind: resource.ImportBlockWithResourceIdentity, ImportStateVerifyIgnore: ignore,
						ExpectNonEmptyPlan: c.typ == "wazuh_user",
					},
				},
			})
		})
	}
}

// TestListResources: terraform query lists the objects with their resource.
func TestListResources(t *testing.T) {
	t.Parallel()
	for _, c := range identityCases {
		t.Run(c.typ, func(t *testing.T) {
			t.Parallel()
			m := NewMockServer(t)
			newFakeWazuh(m)
			query := fmt.Sprintf(`
list %[1]q "all" {
  provider         = wazuh
  include_resource = true
}
`, c.typ)
			checks := []querycheck.QueryResultCheck{
				querycheck.ExpectResourceDisplayName(c.typ+".all", queryfilter.ByDisplayName(knownvalue.StringExact(c.display)), knownvalue.StringExact(c.display)),
				querycheck.ExpectIdentity(c.typ+".all", map[string]knownvalue.Check{"id": anyID}),
			}
			if c.search != "" {
				query += fmt.Sprintf(`
list %[1]q "match" {
  provider = wazuh
  config {
    search = %[2]q
  }
}

list %[1]q "miss" {
  provider = wazuh
  config {
    search = "no-such-object"
  }
}
`, c.typ, c.search)
				checks = append(checks, querycheck.ExpectLength(c.typ+".match", 1), querycheck.ExpectLength(c.typ+".miss", 0))
			}
			resource.UnitTest(t, resource.TestCase{
				ProtoV5ProviderFactories: testProtoV5Factories,
				TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_14_0), skipOnOpenTofu{"list resources"}},
				Steps: []resource.TestStep{
					{Config: mockProviderConfig(m) + c.config},
					{Query: true, Config: query, QueryResultChecks: checks},
				},
			})
		})
	}
}
