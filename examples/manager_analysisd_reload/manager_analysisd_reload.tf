resource "wazuh_manager_analysisd_reload" "ruleset" {
  triggers = { run = "1" }
}
