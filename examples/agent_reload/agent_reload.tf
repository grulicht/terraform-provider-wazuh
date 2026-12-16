resource "wazuh_agent_reload" "default_group" {
  group_id = "default"
  triggers = { run = "1" }
}
