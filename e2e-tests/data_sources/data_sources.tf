data "wazuh_api_info" "this" {}
data "wazuh_agents" "active" { status = "active" }
data "wazuh_groups" "all" {}
data "wazuh_roles" "all" {}
data "wazuh_role" "administrator" { name = "administrator" }
data "wazuh_cluster_status" "this" {}
data "wazuh_config_validation" "this" {}

output "wazuh_version" {
  value = data.wazuh_api_info.this.api_version
}

output "active_agents" {
  value = data.wazuh_agents.active.ids
}

output "groups" {
  value = data.wazuh_groups.all.names
}

output "administrator_role_id" {
  value = data.wazuh_role.administrator.id
}

output "configuration_valid" {
  value = data.wazuh_config_validation.this.valid
}
