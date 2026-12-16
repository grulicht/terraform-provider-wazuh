---
page_title: "Provider: Wazuh"
description: |-
  Manages a Wazuh server (4.14 and 5.0) through the Wazuh server API.
---

# Wazuh Provider

The Wazuh provider manages a [Wazuh](https://wazuh.com) server through the Wazuh server API: agents and groups, the
RBAC of the API (users, roles, policies, security rules), the manager and cluster configuration, the ruleset (4.x),
agent enrollment tokens (5.0) and one-off operations such as restarts, upgrades and scans.

## Example Usage

```terraform
terraform {
  required_providers {
    wazuh = {
      source  = "grulicht/wazuh"
      version = "~> 2.0"
    }
  }
}

provider "wazuh" {
  endpoint = "https://wazuh.example.com:55000"
  user     = "wazuh"
  password = var.wazuh_password

  # Trust the CA of the API certificate instead of skipping the verification.
  ca_cert_file = "${path.module}/root-ca.pem"
}

resource "wazuh_group" "web" {
  group_id = "web"
}
```

The settings can also come from the environment: `WAZUH_ENDPOINT`, `WAZUH_USER`, `WAZUH_PASSWORD`,
`WAZUH_SKIP_SSL_VERIFY`, `WAZUH_CA_CERT_FILE`, `WAZUH_MAX_RETRIES` and `WAZUH_REQUEST_TIMEOUT`.

## Wazuh versions

The provider supports Wazuh 4.14 and Wazuh 5.0 and reads the server version from the API (`GET /`).

Wazuh 5.0 removed a large part of the server API. The types built on it fail on a 5.0 server with an error that
says what to use instead:

| Wazuh 4.x only | On Wazuh 5.0 |
|---|---|
| `wazuh_rule`, `wazuh_decoder`, `wazuh_cdb_list`, data sources `wazuh_rules`, `wazuh_decoders`, `wazuh_cdb_lists` | The ruleset is content of the Wazuh indexer and dashboard. |
| `wazuh_manager_configuration`, `wazuh_manager_restart`, `wazuh_manager_analysisd_reload` | `wazuh_node_configuration`, `wazuh_node_restart`, `wazuh_cluster_reload`: every 5.0 server is a cluster node. |
| `wazuh_node_analysisd_reload` | `wazuh_cluster_reload` |
| `wazuh_agent_reconnect`, `wazuh_agent_node_restart` | `wazuh_agent_reload`, `wazuh_agent_restart` |
| `wazuh_event`, `wazuh_active_response`, `wazuh_logtest`, `wazuh_rootcheck`, `wazuh_syscheck` | No replacement in the server API. |

Added in Wazuh 5.0: `wazuh_enrollment_token`, `wazuh_agent_reload`, `wazuh_cluster_reload`,
`wazuh_agent_vulnerability_scan` and the data source `wazuh_enrollment_tokens`.

On Wazuh 5.0 a few operations need the `administrator` role: reading agent keys (`agent:read_secrets`) and reading
credentials in node configurations (`cluster:read_secrets`, masked as `*****` otherwise).

## Authentication and retries

The provider logs in with `user` and `password` and logs in again when the token expires or a change of
`wazuh_security_config` revokes it.

Requests that failed transiently are retried with backoff (`max_retries`, 5 by default), as long as a retry cannot
apply a change twice: refused connections, the API rate limit (429, at least 15 seconds apart since Wazuh limits per
minute), "daemons not ready" (500 with Wazuh error 1017, while the manager restarts), 503 for GET/PUT/DELETE and,
for GET only, other 5xx answers and dropped connections. This lets a plan continue across a restart of the manager.

## One-off operations

Restarts, reloads, upgrades, scans and similar operations are resources that send their request when they are
created. Changing an argument, or a value of `triggers`, sends it again; destroying the resource does nothing.
Use `triggers` to run an operation after a change:

```terraform
resource "wazuh_node_configuration" "master" {
  node_id           = "node01"
  configuration_xml = file("${path.module}/node01.conf")
}

resource "wazuh_node_restart" "apply" {
  nodes_list = ["node01"]
  triggers   = { config = sha1(wazuh_node_configuration.master.configuration_xml) }
}
```

Restarts and reloads of the manager and nodes wait until the daemons run again (`wait_for_ready`, `wait_timeout`),
so the following resources do not reach a manager that is going down.

## Actions

With Terraform 1.14 or later every one-off operation is also an [action](https://developer.hashicorp.com/terraform/language/invoke-actions)
of the same name, which runs each time it is invoked and keeps nothing in the state:

```terraform
action "wazuh_node_restart" "apply" {
  config {
    nodes_list = ["node01"]
  }
}

resource "wazuh_node_configuration" "master" {
  node_id           = "node01"
  configuration_xml = file("${path.module}/node01.conf")

  lifecycle {
    action_trigger {
      events  = [after_update]
      actions = [action.wazuh_node_restart.apply]
    }
  }
}
```

## Secrets out of the state

- Ephemeral resources (Terraform 1.10+, OpenTofu 1.11+): `wazuh_api_token` (a JWT for other tools, also with an
  authorization context), `wazuh_agent_key` and `wazuh_enrollment_token` exist for one run only.
- Write-only arguments (Terraform 1.11+, OpenTofu 1.11+): `password_wo` of `wazuh_user` and `key_wo` of
  `wazuh_agent` reach the API but neither the plan nor the state; change `*_wo_version` to send a new value.

## Coverage of the Wazuh API

Every operation of the Wazuh server API of 4.14 and 5.0 is covered by a resource, data source, action or ephemeral
resource, except a few left out on purpose (duplicates of a richer endpoint, bulk deletions of every agent's data, the
deprecated GET login); `internal/tools/apicoveragelint/ignore.txt` in the repository lists them with the reason. The
read-only diagnostics (inventories, statistics, logs, MITRE, ...) are data sources whose `result` is the API answer as
JSON.

## Upgrading from v1

Version 2 keeps the configuration syntax, the state and the import IDs of v1.0.0: existing configurations plan no
change after the upgrade (except where v1 planned a change on every run, which v2 fixes). Behaviour that changed:

- A failed item reported by Wazuh with HTTP 200 (for example a restart of a disconnected agent) is an error when
  every item failed and a warning when some did; v1 ignored it.
- Changing an argument of a one-off operation sends it again; v1 only updated the state.
- The relation resources (`wazuh_agent_group`, `wazuh_role_user`, `wazuh_policy_role`,
  `wazuh_security_rule_role`) detect relations removed outside Terraform and can be imported.

<!-- schema generated by tfplugindocs -->
## Schema

### Required

- `endpoint` (String) Full URL of the Wazuh server API (e.g. https://wazuh.example.com:55000). Can be set with WAZUH_ENDPOINT.
- `password` (String, Sensitive) Password of the Wazuh API user. Can be set with WAZUH_PASSWORD.
- `user` (String, Sensitive) Wazuh API user. Can be set with WAZUH_USER.

### Optional

- `ca_cert_file` (String) Path to a PEM file with the CA certificate(s) that signed the API's TLS certificate, instead of skipping the verification. Can be set with WAZUH_CA_CERT_FILE.
- `custom_headers` (Map of String) Headers added to every request (e.g. for an authenticating proxy in front of the API).
- `max_retries` (Number) How many times a request that failed transiently is retried, with exponential backoff (1s, 2s, 4s, ...). Only retries that cannot apply a change twice are made: a refused connection, the rate limiter (429) and "daemons not ready" (500, Wazuh error 1017, while the manager restarts) for any method, 503 for GET/PUT/DELETE, and 502/504 or a dropped connection for GET only. 0 disables retries. Can be set with WAZUH_MAX_RETRIES. Defaults to 5.
- `request_timeout` (String) Time limit of a single request, as a Go duration (e.g. "2m"). Empty (the default) sets no limit; requests are still cancelled when the Terraform operation is. Can be set with WAZUH_REQUEST_TIMEOUT.
- `skip_ssl_verify` (Boolean) Skip the verification of the API's TLS certificate (self-signed certificates). Can be set with WAZUH_SKIP_SSL_VERIFY. Defaults to false.
