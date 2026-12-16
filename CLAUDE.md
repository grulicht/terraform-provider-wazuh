# Wazuh Terraform Provider

## Project Overview
Terraform/OpenTofu provider for the Wazuh server API, on terraform-plugin-framework served over protocol 5
(`internal/server.go`). It supports Wazuh 4.14 and 5.0. Up to v1.0.0 it used Plugin SDK v2; v2 kept every schema,
state and import ID (`internal/schema_compat_test.go` compares the schema with `internal/testdata/schema_v1.0.0.json`,
`TestUpgradeFromV100` applies each resource with v1.0.0 and plans it with the build).

## Build & Test

```bash
make build                 # compile the provider
make unit-test             # unit + upgrade tests (needs terraform; mirrors v1.0.0 via scripts/tf-test-mirror.sh)
make lint                  # golangci-lint (gofumpt formatting)
make schema-lint sensitive-lint import-doc-lint docs-drift-check
make docs-generate         # docs/ from templates/ (never edit docs/ by hand)
make api-coverage          # every Wazuh API operation is called by the unit tests or listed in ignore.txt
make sec                   # trivy + govulncheck
make validate-local        # validate examples/ and e2e-tests/ against the local build
make acc-up WAZUH_VERSION=4.14.11 && make testacc WAZUH_VERSION=4.14.11 && make acc-down WAZUH_VERSION=4.14.11
```

Stop the acceptance manager (`make acc-down`) after testing.

## Project Structure

- `internal/client.go` - `APIClient`: login, JWT renewal on 401 (`authTransport`), `ServerVersion`
- `internal/retry_transport.go` - retries that cannot apply a change twice (429, 500/1017, resets for GET, ...)
- `internal/helpers.go` - `doJSON`, `doWazuh`/`doWazuhStrict` (the `{data, message, error}` envelope), `doRaw`,
  `listAll`, `isAPINotFound` (`notFoundCodes` from Wazuh's `exception.py`)
- `internal/version.go` - `requireWazuh4` / `requireWazuh5` and the replacement hints
- `internal/fw_provider.go`, `fw_registry.go` - provider schema/Configure and the type registries
- `internal/fw_schema.go` - schema building blocks (`compatDefault` keeps v1.0.0 state planning no change)
- `internal/fw_action_resource.go` - generic `actionResource[T]` for one-off requests (restart, upgrade, ...)
- `internal/fw_actions.go` - actions (Terraform 1.14+) derived from the action resources without read/delete
- `internal/fw_ephemeral.go` - ephemeral resources (`wazuh_api_token`, `wazuh_agent_key`, `wazuh_enrollment_token`)
- `internal/fw_wait.go` - `wait_for_ready` after restarts and reloads (polls the daemon status)
- `internal/fw_data_sources_api.go` - `jsonDataSource`: read endpoints exposed as `result` JSON + `query` map
- `internal/fw_data_sources_manager.go` - typed manager/cluster/agents-summary/current-user data sources
- `internal/fw_resource_*.go`, `fw_data_sources.go` - resources and data sources
- `internal/fake_wazuh_test.go` - stateful fake Wazuh API for the unit tests; `testhelpers_test.go` - `MockServer`
- `internal/fw_acc_test.go` - acceptance tests (`TF_ACC=1`, `WAZUH_*`); `docker/acc/` - manager-only compose files
- `internal/tools/` - lint tools run in CI
- `templates/` - documentation templates; `docs/` - generated

## Key Conventions

- Every attribute has a Description (schemalint); secrets are Sensitive (sensitivelint).
- Protocol 5 has no nested attributes: lists of objects are `ListAttribute` with an `ObjectType` (see `dsList`).
- Wazuh answers HTTP 200 with `"error": 1|2` and `failed_items` when items fail: use `doWazuhStrict` or
  `failure()`; action resources use `actionFailure` (all failed = error, some = warning).
- A missing object can come as 404, as a 4xx with a Wazuh code, or as HTTP 200 with failed items (e.g. 1415 for a
  missing rules file): check with `isAPINotFound`.
- APIs Wazuh 5.0 removed gate Create/Read/Delete with `requireWazuh4(..., hint)`; 5.0-only APIs with `requireWazuh5`.
- Read keeps the configured form of XML/JSON documents Wazuh reformats (`keepStateText`, `keepStateJSON`) and the
  schema uses `textSemanticEqual` / `jsonSemanticEqual` plan modifiers.
- An optional argument with a default: `optionalString` / `optionalBool` (optional+computed with `compatDefault`),
  never a framework `Default` (v1.0.0 state holds null or the zero value).
- Every operation of the Wazuh API specs (4.14.11, 5.0.0) is covered or in
  `internal/tools/apicoveragelint/ignore.txt` with a reason; the unit tests record the calls (`recordAPICall`).
- Write-only arguments (`*_wo` + `*_wo_version`) are not Sensitive: they never reach the state, and a new sensitive
  attribute would plan an update of v1.0.0 state under `-refresh=false`.
- A new resource needs: registration in `fw_registry.go`, a unit test against `fakeWazuh`, an upgrade case in
  `fw_upgrade_test.go` if it existed in v1.0.0, a template in `templates/resources/`, an example in `examples/`.

## Wazuh specifics

- Rate limit: `max_request_per_minute` (default 300) answers 429 without Retry-After; the provider waits >= 15s.
- `PUT /security/config` revokes every token: the next request gets 401 and the client logs in again.
- Wazuh 5.0: no agent 000, default API user `wazuh` without a default password, reading agent keys needs
  `agent:read_secrets` (administrator), node configurations mask credentials without `cluster:read_secrets`.
- Wazuh 5.0 Docker images need certificates owned by `root:wazuh-manager` (see `docker/acc/docker-compose.5.yml`).
