<p align="center">
  <a href="https://registry.terraform.io/providers/grulicht/wazuh/latest/docs">
    <img src="https://camo.githubusercontent.com/cdda8928975712cecce7be8b6a1506e3b327b1643cd3391dcf40515e25b54f73/68747470733a2f2f7777772e6461746f636d732d6173736574732e636f6d2f323838352f313733313337333331302d7465727261666f726d5f77686974652e737667" alt="Terraform Logo" width="200">
  </a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://github.com/grulicht/terraform-provider-wazuh">
    <img src="https://wazuh.com/uploads/2022/05/Logo-blogpost.png" alt="terraform-provider-wazuh" width="200">
  </a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://search.opentofu.org/provider/grulicht/wazuh/latest">
    <img src="https://raw.githubusercontent.com/opentofu/brand-artifacts/main/full/transparent/SVG/on-dark.svg#gh-dark-mode-only" alt="wazuh-provider-opentofu" width="200">
  </a>
  <h3 align="center" style="font-weight: bold">Terraform Provider for Wazuh</h3>
  <p align="center">
    <a href="https://github.com/grulicht/terraform-provider-wazuh/graphs/contributors">
      <img alt="Contributors" src="https://img.shields.io/github/contributors/grulicht/terraform-provider-wazuh">
    </a>
    <a href="https://golang.org/doc/devel/release.html">
      <img alt="GitHub go.mod Go version" src="https://img.shields.io/github/go-mod/go-version/grulicht/terraform-provider-wazuh">
    </a>
    <a href="https://github.com/grulicht/terraform-provider-wazuh/actions?query=workflow%3Arelease">
      <img alt="GitHub Workflow Status" src="https://img.shields.io/github/actions/workflow/status/grulicht/terraform-provider-wazuh/release.yml?tag=latest&label=release">
    </a>
    <a href="https://github.com/grulicht/terraform-provider-wazuh/releases">
      <img alt="GitHub release (latest by date including pre-releases)" src="https://img.shields.io/github/v/release/grulicht/terraform-provider-wazuh?include_prereleases">
    </a>
  </p>
  <p align="center">
    <a href="https://github.com/grulicht/terraform-provider-wazuh/tree/main/docs"><strong>Explore the docs »</strong></a>
  </p>
</p>

# 🛡️ Wazuh Terraform/OpenTofu Provider

A Terraform/OpenTofu provider for [Wazuh](https://wazuh.com/): agents and groups, the RBAC of the Wazuh API, the
manager and cluster configuration, the ruleset, agent enrollment tokens and one-off operations (restarts, reloads,
upgrades, scans), through the Wazuh server API.

## Supported versions

| | Versions |
|---|---|
| Wazuh | **4.14** and **5.0** (the provider reads the server version and explains when a type needs the other one) |
| Terraform | 1.0 and later |
| OpenTofu | 1.6 and later |
| Go (building from source) | see `go.mod` |

Wazuh 5.0 removed a large part of the server API (the ruleset files, `/manager/*`, logtest, rootcheck, syscheck, ...).
The [provider documentation](docs/index.md#wazuh-versions) lists what to use instead on 5.0.

## Example

```hcl
terraform {
  required_providers {
    wazuh = {
      source  = "grulicht/wazuh"
      version = "~> 2.0"
    }
  }
}

provider "wazuh" {
  endpoint     = "https://wazuh.example.com:55000"
  user         = "wazuh"
  password     = var.wazuh_password
  ca_cert_file = "${path.module}/root-ca.pem" # or skip_ssl_verify = true for self-signed test setups
}

resource "wazuh_group" "web" {
  group_id = "web"
}

resource "wazuh_group_configuration" "web" {
  group_id          = wazuh_group.web.group_id
  configuration_xml = file("${path.module}/agent.conf")
}

resource "wazuh_agent_restart_group" "web" {
  group_id = wazuh_group.web.group_id
  triggers = { config = sha1(wazuh_group_configuration.web.configuration_xml) }
}
```

The settings can also come from `WAZUH_ENDPOINT`, `WAZUH_USER`, `WAZUH_PASSWORD`, `WAZUH_SKIP_SSL_VERIFY`,
`WAZUH_CA_CERT_FILE`, `WAZUH_MAX_RETRIES` and `WAZUH_REQUEST_TIMEOUT`. The provider renews its API token when it
expires and retries requests that failed transiently (rate limit, a manager restarting); see the
[provider documentation](docs/index.md).

## Resources

| Resource | Wazuh | Import | Documentation |
|---|---|---|---|
| `wazuh_agent` | 4.14, 5.0 | ✅ | [docs](docs/resources/agent.md) · [example](examples/agent/) |
| `wazuh_agent_group` | 4.14, 5.0 | ✅ | [docs](docs/resources/agent_group.md) · [example](examples/agent_group/) |
| `wazuh_group` | 4.14, 5.0 | ✅ | [docs](docs/resources/group.md) · [example](examples/group/) |
| `wazuh_group_configuration` | 4.14, 5.0 | ✅ | [docs](docs/resources/group_configuration.md) · [example](examples/group_configuration/) |
| `wazuh_agent_restart` | 4.14, 5.0 | – | [docs](docs/resources/agent_restart.md) · [example](examples/agent_restart/) |
| `wazuh_agent_restart_group` | 4.14, 5.0 | – | [docs](docs/resources/agent_restart_group.md) · [example](examples/agent_restart_group/) |
| `wazuh_agent_upgrade` | 4.14, 5.0 | – | [docs](docs/resources/agent_upgrade.md) · [example](examples/agent_upgrade/) |
| `wazuh_agent_upgrade_custom` | 4.14, 5.0 | – | [docs](docs/resources/agent_upgrade_custom.md) · [example](examples/agent_upgrade_custom/) |
| `wazuh_agent_reconnect` | 4.14 | – | [docs](docs/resources/agent_reconnect.md) · [example](examples/agent_reconnect/) |
| `wazuh_agent_node_restart` | 4.14 | – | [docs](docs/resources/agent_node_restart.md) · [example](examples/agent_node_restart/) |
| `wazuh_agent_reload` | 5.0 | – | [docs](docs/resources/agent_reload.md) · [example](examples/agent_reload/) |
| `wazuh_agent_vulnerability_scan` | 5.0 | – | [docs](docs/resources/agent_vulnerability_scan.md) · [example](examples/agent_vulnerability_scan/) |
| `wazuh_enrollment_token` | 5.0 | ✅ | [docs](docs/resources/enrollment_token.md) · [example](examples/enrollment_token/) |
| `wazuh_user` | 4.14, 5.0 | ✅ | [docs](docs/resources/user.md) · [example](examples/user/) |
| `wazuh_role` | 4.14, 5.0 | ✅ | [docs](docs/resources/role.md) · [example](examples/role/) |
| `wazuh_policy` | 4.14, 5.0 | ✅ | [docs](docs/resources/policy.md) · [example](examples/policy/) |
| `wazuh_security_rule` | 4.14, 5.0 | ✅ | [docs](docs/resources/security_rule.md) · [example](examples/security_rule/) |
| `wazuh_role_user` | 4.14, 5.0 | ✅ | [docs](docs/resources/role_user.md) · [example](examples/security_rule_policy_role_user/) |
| `wazuh_policy_role` | 4.14, 5.0 | ✅ | [docs](docs/resources/policy_role.md) · [example](examples/security_rule_policy_role_user/) |
| `wazuh_security_rule_role` | 4.14, 5.0 | ✅ | [docs](docs/resources/security_rule_role.md) · [example](examples/security_rule_policy_role_user/) |
| `wazuh_security_config` | 4.14, 5.0 | ✅ | [docs](docs/resources/security_config.md) · [example](examples/security_config/) |
| `wazuh_node_configuration` | 4.14, 5.0 | ✅ | [docs](docs/resources/node_configuration.md) · [example](examples/node_configuration/) |
| `wazuh_node_restart` | 4.14, 5.0 | – | [docs](docs/resources/node_restart.md) · [example](examples/node_restart/) |
| `wazuh_cluster_reload` | 5.0 | – | [docs](docs/resources/cluster_reload.md) · [example](examples/cluster_reload/) |
| `wazuh_manager_configuration` | 4.14 | ✅ | [docs](docs/resources/manager_configuration.md) · [example](examples/manager_configuration/) |
| `wazuh_manager_restart` | 4.14 | – | [docs](docs/resources/manager_restart.md) · [example](examples/manager_restart/) |
| `wazuh_manager_analysisd_reload` | 4.14 | – | [docs](docs/resources/manager_analysisd_reload.md) · [example](examples/manager_analysisd_reload/) |
| `wazuh_node_analysisd_reload` | 4.14 | – | [docs](docs/resources/node_analysisd_reload.md) · [example](examples/node_analysisd_reload/) |
| `wazuh_rule` | 4.14 | ✅ | [docs](docs/resources/rule.md) · [example](examples/rule/) |
| `wazuh_decoder` | 4.14 | ✅ | [docs](docs/resources/decoder.md) · [example](examples/decoder/) |
| `wazuh_cdb_list` | 4.14 | ✅ | [docs](docs/resources/cdb_list.md) · [example](examples/cdb_list/) |
| `wazuh_event` | 4.14 | – | [docs](docs/resources/event.md) · [example](examples/event/) |
| `wazuh_active_response` | 4.14 | – | [docs](docs/resources/active_response.md) · [example](examples/active_response/) |
| `wazuh_logtest` | 4.14 | ✅ | [docs](docs/resources/logtest.md) · [example](examples/logtest/) |
| `wazuh_rootcheck` | 4.14 | ✅ | [docs](docs/resources/rootcheck.md) · [example](examples/rootcheck/) |
| `wazuh_syscheck` | 4.14 | ✅ | [docs](docs/resources/syscheck.md) · [example](examples/syscheck/) |

Resources without import send a one-off request: it is sent when the resource is created and again when an argument
or `triggers` changes.

## Data sources

| Data source | Wazuh | Documentation |
|---|---|---|
| `wazuh_api_info` | 4.14, 5.0 | [docs](docs/data-sources/api_info.md) |
| `wazuh_agent` | 4.14, 5.0 | [docs](docs/data-sources/agent.md) |
| `wazuh_agents` | 4.14, 5.0 | [docs](docs/data-sources/agents.md) |
| `wazuh_agent_key` | 4.14, 5.0 | [docs](docs/data-sources/agent_key.md) |
| `wazuh_groups` | 4.14, 5.0 | [docs](docs/data-sources/groups.md) |
| `wazuh_group_configuration` | 4.14, 5.0 | [docs](docs/data-sources/group_configuration.md) |
| `wazuh_users` | 4.14, 5.0 | [docs](docs/data-sources/users.md) |
| `wazuh_user` | 4.14, 5.0 | [docs](docs/data-sources/user.md) |
| `wazuh_roles` | 4.14, 5.0 | [docs](docs/data-sources/roles.md) |
| `wazuh_role` | 4.14, 5.0 | [docs](docs/data-sources/role.md) |
| `wazuh_policies` | 4.14, 5.0 | [docs](docs/data-sources/policies.md) |
| `wazuh_policy` | 4.14, 5.0 | [docs](docs/data-sources/policy.md) |
| `wazuh_security_rules` | 4.14, 5.0 | [docs](docs/data-sources/security_rules.md) |
| `wazuh_security_config` | 4.14, 5.0 | [docs](docs/data-sources/security_config.md) |
| `wazuh_cluster_nodes` | 4.14, 5.0 | [docs](docs/data-sources/cluster_nodes.md) |
| `wazuh_config_validation` | 4.14, 5.0 | [docs](docs/data-sources/config_validation.md) |
| `wazuh_rules` | 4.14 | [docs](docs/data-sources/rules.md) |
| `wazuh_decoders` | 4.14 | [docs](docs/data-sources/decoders.md) |
| `wazuh_cdb_lists` | 4.14 | [docs](docs/data-sources/cdb_lists.md) |
| `wazuh_enrollment_tokens` | 5.0 | [docs](docs/data-sources/enrollment_tokens.md) |

## Upgrading from v1

v2 keeps the configuration syntax, the state and the import IDs of v1.0.0, so existing configurations plan no change.
What changed is listed in the [provider documentation](docs/index.md#upgrading-from-v1): mainly, a request Wazuh
refuses for every item is now an error (v1 ignored it), and the relation resources detect changes made outside
Terraform.

## Development

```sh
make build              # build the provider
make unit-test          # unit tests: real Terraform against a fake Wazuh API, upgrade tests from v1.0.0
make lint               # golangci-lint
make schema-lint sensitive-lint import-doc-lint docs-drift-check
make docs-generate      # docs/ is generated from templates/ - edit the templates
make validate-local     # validate examples/ and e2e-tests/ with the local build
```

### Acceptance tests

The acceptance tests run against a real Wazuh manager in Docker (only the manager, no indexer or dashboard):

```sh
make acc-up WAZUH_VERSION=4.14.11   # or 5.0.0
make testacc WAZUH_VERSION=4.14.11
make acc-down WAZUH_VERSION=4.14.11
```

CI runs them for Wazuh 4.14 and 5.0 on every pull request and weekly.

### End-to-end tests

`make up` starts a full Wazuh 4.14 stack (manager, indexer, dashboard on `https://localhost:443`, user `admin` /
`SecretPassword`; API user `wazuh-wui` / `MyS3cr37P450r.*-`). The e2e workflows apply the configurations in
`e2e-tests/` against it with a connected agent, on pull requests and daily.

### Trying a local build

```sh
make build
make install-plugin
```

and use `source = "localdomain/local/wazuh"` in `required_providers`, or point a `dev_overrides` block at the built
binary.

## Contributing

Missing a resource or found a bug? [Open an issue](https://github.com/grulicht/terraform-provider-wazuh/issues) or a
pull request; see [CONTRIBUTING.md](./.github/CONTRIBUTING.md).

## License

MIT, see [LICENSE](LICENSE).
