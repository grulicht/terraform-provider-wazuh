# Changelog

## 2.0.0 (2026-12-16)

Version 2 is a rewrite on terraform-plugin-framework that supports Wazuh 4.14 and 5.0 and covers the whole Wazuh
server API. Configurations, state and import IDs of v1.0.0 keep working: existing configurations plan no change
after the upgrade, except where v1 planned a change on every run.

### Breaking changes

- A request Wazuh refuses for every item (HTTP 200 with `"error"` and `failed_items`, e.g. a restart of a
  disconnected agent) is an error; when only some items fail it is a warning. v1 ignored both.
- Changing an argument of a one-off operation (restart, upgrade, reload, scan, ...) sends it again; v1 only updated
  the state.
- Restarts and reloads of the manager and nodes wait until the daemons run again (`wait_for_ready = false` restores
  the v1 behaviour).
- Requires Go 1.27 to build from source.

### Wazuh 5.0

- The provider reads the server version; the types of APIs Wazuh 5.0 removed (ruleset files, `/manager/*`, logtest,
  rootcheck, syscheck, events, active responses, ...) fail on 5.0 with what to use instead.
- New: `wazuh_enrollment_token`, `wazuh_enrollment_tokens_purge`, `wazuh_agent_reload`, `wazuh_cluster_reload`,
  `wazuh_agent_vulnerability_scan`, data sources `wazuh_enrollment_tokens` and `wazuh_node_remoted_tls`.

### New features

- Every operation of the Wazuh API of 4.14 and 5.0 is covered (192 operations; 8 left out with a reason), checked in
  CI against the newest Wazuh release weekly.
- 51 data sources, among them agents, groups, RBAC, cluster and manager status, statistics, logs, inventories
  (syscollector, SCA, CIS-CAT), MITRE ATT&CK and the RBAC catalog.
- Actions (Terraform 1.14+) for every one-off operation.
- Ephemeral resources (Terraform 1.10+): `wazuh_api_token` (also with an authorization context), `wazuh_agent_key`,
  `wazuh_enrollment_token`.
- Write-only arguments (Terraform 1.11+): `password_wo` of `wazuh_user`, `key_wo` of `wazuh_agent`.
- Resource identity (Terraform 1.12+) and list resources for `terraform query` (Terraform 1.14+) for agents, groups,
  users, roles, policies and security rules.
- `triggers` on every one-off operation, to run it again after a change.
- Provider settings `ca_cert_file`, `custom_headers`, `max_retries`, `request_timeout`.
- The JWT is renewed when it expires or is revoked; transient failures (rate limit, a manager restarting, dropped
  connections of reads) are retried.
- `wazuh_user.allow_run_as`.

### Fixes

- `wazuh_agent` without `ip` no longer plans a replacement on every run; the key is read on import.
- `wazuh_group_configuration` reads agent.conf (v1 read its JSON form); indentation Wazuh adds to stored XML is not a
  change, for the configuration and ruleset files too.
- `wazuh_agent_group`, `wazuh_role_user`, `wazuh_policy_role` and `wazuh_security_rule_role` detect relations removed
  outside Terraform and can be imported; `wazuh_security_config` can be imported.
- `wazuh_policy` and `wazuh_security_rule` compare their documents as JSON.
- A missing ruleset file (HTTP 200 with error 1415/1503/1802) and refused uploads are detected.

### Development

- Unit tests against a fake Wazuh API, upgrade tests from v1.0.0, acceptance tests against Wazuh 4.14 (standalone and
  cluster) and 5.0 in Docker, tests with Terraform and OpenTofu.
- Documentation generated from templates (tfplugindocs), lint tools for descriptions, secrets, imports and
  documentation drift, golangci-lint, trivy and govulncheck, dependabot.
