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
| `wazuh_enrollment_tokens_purge` | 5.0 | – | [docs](docs/resources/enrollment_tokens_purge.md) |
| `wazuh_api_tokens_revoke` | 4.14, 5.0 | – | [docs](docs/resources/api_tokens_revoke.md) |

Resources without import send a one-off request: it is sent when the resource is created and again when an argument
or `triggers` changes.

## Data sources

| Data source | Wazuh | What it reads |
|---|---|---|
| `wazuh_agent` | 4.14, 5.0 | Looks an agent up by ID or by name (GET /agents). |
| `wazuh_agent_configuration` | 4.14 | Active configuration of an agent component (GET /agents/{agent_id}/config/{component}/{configuration}). |
| `wazuh_agent_group_sync` | 4.14 | Whether the agent has the current configuration of its groups (GET /agents/{agent_id}/group/is_sync). |
| `wazuh_agent_key` | 4.14, 5.0 | Reads the key of an agent (GET /agents/{agent_id}/key), e.g. to register it with manage_agents. |
| `wazuh_agent_stats` | 4.14 | Statistics of an agent: of its daemons (GET /agents/{agent_id}/daemons/stats) or of a component (GET /agents/{agent_id}/stats/{component}). |
| `wazuh_agent_upgrade_results` | 4.14 | Results of the agent upgrade tasks (GET /agents/upgrade_result). |
| `wazuh_agents` | 4.14, 5.0 | Lists agents (GET /agents), optionally filtered. |
| `wazuh_agents_distinct` | 4.14, 5.0 | Distinct values of agent fields with the number of agents for each (GET /agents/stats/distinct), e.g. the agent versions in use. |
| `wazuh_agents_summary` | 4.14, 5.0 | Summary of the agents: connection and configuration status (GET /agents/summary/status), operating systems (GET /agents/summary/os), the summary by group, OS and version (GET /agents/summary) and the overview (GET /overview/agents). |
| `wazuh_api_configuration` | 4.14, 5.0 | Configuration of the Wazuh API (GET /cluster/api/config, or GET /manager/api/config on a 4.x manager without cluster). |
| `wazuh_api_info` | 4.14, 5.0 | Information about the Wazuh server API (GET /): its version (e.g. to choose resources by Wazuh version), revision and host. |
| `wazuh_cdb_lists` | 4.14 | Lists the CDB lists of the manager (GET /lists). |
| `wazuh_ciscat_results` | 4.14 | CIS-CAT results of an agent (GET /ciscat/{agent_id}/results) or of every agent (GET /experimental/ciscat/results). |
| `wazuh_cluster_nodes` | 4.14, 5.0 | Lists the nodes of the Wazuh cluster (GET /cluster/nodes). |
| `wazuh_cluster_ruleset_sync` | 4.14 | Whether the ruleset of every cluster node is synchronized with the master (GET /cluster/ruleset/synchronization). |
| `wazuh_cluster_status` | 4.14, 5.0 | Status of the Wazuh cluster (GET /cluster/status), the node that answers (GET /cluster/local/info), its cluster configuration (GET /cluster/local/config) and the health of every node (GET /cluster/healthcheck). |
| `wazuh_config_validation` | 4.14, 5.0 | Validates the configuration of the manager or of every cluster node (GET /cluster/configuration/validation, or GET /manager/configuration/validation on a standalone 4.x manager), e.g. in a check block or a precondition before a restart. |
| `wazuh_current_user` | 4.14, 5.0 | The API user the provider authenticates as (GET /security/users/me) and its effective permissions (GET /security/users/me/policies), e.g. to check a precondition before managing RBAC. |
| `wazuh_decoder_parents` | 4.14 | Parent decoders (GET /decoders/parents). |
| `wazuh_decoders` | 4.14 | Lists the decoders of the manager (GET /decoders). |
| `wazuh_enrollment_tokens` | 5.0 | Lists the agent enrollment tokens (GET /agents/enrollment-tokens, Wazuh 5.0). |
| `wazuh_group_configuration` | 4.14, 5.0 | Reads the agent.conf of a group (GET /groups/{group_id}/files/agent.conf) and the IDs of its agents. |
| `wazuh_group_files` | 4.14, 5.0 | Files of an agent group (GET /groups/{group_id}/files): agent.conf, merged.mg and the shared files. |
| `wazuh_groups` | 4.14, 5.0 | Lists the agent groups (GET /groups). |
| `wazuh_manager_component_configuration` | 4.14, 5.0 | Active configuration of a component of the manager or of a cluster node (GET /manager/configuration/{component}/{configuration} or /cluster/{node_id}/configuration/{component}/{configuration}). |
| `wazuh_manager_daemon_stats` | 4.14, 5.0 | Statistics of the daemons of the manager or of a cluster node (GET /manager/daemons/stats or /cluster/{node_id}/daemons/stats). |
| `wazuh_manager_info` | 4.14, 5.0 | Basic information of the manager or of a cluster node: version, type, installation path (GET /manager/info, /cluster/{node_id}/info, or the local node on Wazuh 5.0). |
| `wazuh_manager_logs` | 4.14, 5.0 | Logs of the manager or of a cluster node (GET /manager/logs or /cluster/{node_id}/logs), or their summary by tag (view = summary). |
| `wazuh_manager_stats` | 4.14 | Statistics of the manager or of a cluster node (GET /manager/stats[/hourly\|weekly\|analysisd\|remoted] or /cluster/{node_id}/stats/...). |
| `wazuh_manager_status` | 4.14, 5.0 | Status of the daemons of the manager or of a cluster node (GET /manager/status or /cluster/{node_id}/status), e.g. to check a restart finished. |
| `wazuh_manager_version_check` | 4.14 | Available Wazuh updates, as the manager last checked them (GET /manager/version/check). |
| `wazuh_mitre` | 4.14, 5.0 | MITRE ATT&CK database of the manager (GET /mitre/{type}). |
| `wazuh_node_remoted_tls` | 5.0 | TLS status of the HTTPS agent listener of a cluster node (GET /cluster/{node_id}/daemons/remoted/tls, Wazuh 5.0). |
| `wazuh_policies` | 4.14, 5.0 | Lists the RBAC policies of the Wazuh API (GET /security/policies), the built-in ones included. |
| `wazuh_policy` | 4.14, 5.0 | Looks an RBAC policy up by name (GET /security/policies), e.g. to use a built-in one. |
| `wazuh_role` | 4.14, 5.0 | Looks an RBAC role up by name (GET /security/roles), e.g. to use a built-in one. |
| `wazuh_roles` | 4.14, 5.0 | Lists the RBAC roles of the Wazuh API (GET /security/roles), the built-in ones included. |
| `wazuh_rule_groups` | 4.14 | Groups of the rules (GET /rules/groups). |
| `wazuh_rule_requirements` | 4.14 | Requirements of a compliance standard the rules map to (GET /rules/requirement/{requirement}). |
| `wazuh_rules` | 4.14 | Lists the rules of the manager (GET /rules). |
| `wazuh_ruleset_files` | 4.14 | Files of the ruleset (GET /rules/files, /decoders/files or /lists/files). |
| `wazuh_sca` | 4.14 | Security configuration assessment of an agent: its policies (GET /sca/{agent_id}) or the checks of one policy (GET /sca/{agent_id}/checks/{policy_id}). |
| `wazuh_scan_findings` | 4.14 | Findings of the rootcheck or syscheck (FIM) scans of an agent (GET /{scan}/{agent_id}), or the time of its last scan (GET /{scan}/{agent_id}/last_scan). |
| `wazuh_security_actions` | 4.14, 5.0 | RBAC actions of the Wazuh API, with the resources and endpoints each covers (GET /security/actions), to write policies. |
| `wazuh_security_config` | 4.14, 5.0 | Reads the security configuration of the Wazuh API (GET /security/config). |
| `wazuh_security_resources` | 4.14, 5.0 | RBAC resources of the Wazuh API (GET /security/resources), to write policies. |
| `wazuh_security_rules` | 4.14, 5.0 | Lists the RBAC security rules of the Wazuh API (GET /security/rules), the built-in ones included. |
| `wazuh_syscollector` | 4.14 | System inventory of agents (GET /syscollector/{agent_id}/{type}, or GET /experimental/syscollector/{type} for every agent). |
| `wazuh_tasks` | 4.14 | Status of the manager's tasks, e.g. agent upgrades (GET /tasks/status). |
| `wazuh_user` | 4.14, 5.0 | Looks an RBAC user up by name (GET /security/users), e.g. to use a built-in one. |
| `wazuh_users` | 4.14, 5.0 | Lists the RBAC users of the Wazuh API (GET /security/users), the built-in ones included. |

## Actions

Terraform 1.14+: every one-off operation is also an action (`action "wazuh_node_restart" "apply" { ... }`), run from
an `action_trigger` or with `terraform apply -invoke`: [`wazuh_active_response`](docs/actions/active_response.md), [`wazuh_agent_node_restart`](docs/actions/agent_node_restart.md), [`wazuh_agent_reconnect`](docs/actions/agent_reconnect.md), [`wazuh_agent_reload`](docs/actions/agent_reload.md), [`wazuh_agent_restart`](docs/actions/agent_restart.md), [`wazuh_agent_restart_group`](docs/actions/agent_restart_group.md), [`wazuh_agent_upgrade`](docs/actions/agent_upgrade.md), [`wazuh_agent_upgrade_custom`](docs/actions/agent_upgrade_custom.md), [`wazuh_agent_vulnerability_scan`](docs/actions/agent_vulnerability_scan.md), [`wazuh_api_tokens_revoke`](docs/actions/api_tokens_revoke.md), [`wazuh_cluster_reload`](docs/actions/cluster_reload.md), [`wazuh_enrollment_tokens_purge`](docs/actions/enrollment_tokens_purge.md), [`wazuh_event`](docs/actions/event.md), [`wazuh_manager_analysisd_reload`](docs/actions/manager_analysisd_reload.md), [`wazuh_manager_restart`](docs/actions/manager_restart.md), [`wazuh_node_analysisd_reload`](docs/actions/node_analysisd_reload.md), [`wazuh_node_restart`](docs/actions/node_restart.md).

## Ephemeral resources

Terraform 1.10+ / OpenTofu 1.11+, never stored in the plan or state:
[`wazuh_agent_key`](docs/ephemeral-resources/agent_key.md), [`wazuh_api_token`](docs/ephemeral-resources/api_token.md), [`wazuh_enrollment_token`](docs/ephemeral-resources/enrollment_token.md). `wazuh_user` and `wazuh_agent` also take
their secrets as write-only arguments (`password_wo`, `key_wo`).

## Import and terraform query

Agents, groups, users, roles, policies and security rules have a resource identity (import blocks by identity,
Terraform 1.12+) and a list resource: `terraform query` (Terraform 1.14+) lists the existing objects and
`-generate-config-out` writes their `import` blocks and configuration, e.g. to take over an existing Wazuh.

## Wazuh API coverage

Every operation of the Wazuh server API of 4.14.11 and 5.0.0 is covered, apart from 8 left out with a reason in
[`ignore.txt`](internal/tools/apicoveragelint/ignore.txt). `make api-coverage` checks it, and CI checks the newest Wazuh
release weekly.

## Upgrading from v1

See the [changelog](CHANGELOG.md) for everything v2 adds and changes.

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
make api-coverage       # every Wazuh API operation covered or listed in ignore.txt
make sec                # trivy and govulncheck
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
