<!-- BEGIN_TF_DOCS -->


## Providers

| Name | Version |
| ---- | ------- |
| <a name="provider_wazuh"></a> [wazuh](#provider\_wazuh) | n/a |

## Resources

| Name | Type |
| ---- | ---- |
| [wazuh_agents.active](https://registry.terraform.io/providers/grulicht/wazuh/latest/docs/data-sources/agents) | data source |
| [wazuh_api_info.this](https://registry.terraform.io/providers/grulicht/wazuh/latest/docs/data-sources/api_info) | data source |
| [wazuh_cluster_status.this](https://registry.terraform.io/providers/grulicht/wazuh/latest/docs/data-sources/cluster_status) | data source |
| [wazuh_config_validation.this](https://registry.terraform.io/providers/grulicht/wazuh/latest/docs/data-sources/config_validation) | data source |
| [wazuh_groups.all](https://registry.terraform.io/providers/grulicht/wazuh/latest/docs/data-sources/groups) | data source |
| [wazuh_role.administrator](https://registry.terraform.io/providers/grulicht/wazuh/latest/docs/data-sources/role) | data source |
| [wazuh_roles.all](https://registry.terraform.io/providers/grulicht/wazuh/latest/docs/data-sources/roles) | data source |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_wazuh_api_password"></a> [wazuh\_api\_password](#input\_wazuh\_api\_password) | Wazuh password of admin user | `string` | `"MyS3cr37P450r.*-"` | no |
| <a name="input_wazuh_api_user"></a> [wazuh\_api\_user](#input\_wazuh\_api\_user) | Wazuh admin user | `string` | `"wazuh-wui"` | no |
| <a name="input_wazuh_endpoint"></a> [wazuh\_endpoint](#input\_wazuh\_endpoint) | Wazuh URL | `string` | `"https://localhost:55000"` | no |
| <a name="input_wazuh_skip_ssl_verify"></a> [wazuh\_skip\_ssl\_verify](#input\_wazuh\_skip\_ssl\_verify) | Whether to skip SSL certificate verification when connecting to the Wazuh API. | `bool` | `true` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_active_agents"></a> [active\_agents](#output\_active\_agents) | n/a |
| <a name="output_administrator_role_id"></a> [administrator\_role\_id](#output\_administrator\_role\_id) | n/a |
| <a name="output_configuration_valid"></a> [configuration\_valid](#output\_configuration\_valid) | n/a |
| <a name="output_groups"></a> [groups](#output\_groups) | n/a |
| <a name="output_wazuh_version"></a> [wazuh\_version](#output\_wazuh\_version) | n/a |
<!-- END_TF_DOCS -->