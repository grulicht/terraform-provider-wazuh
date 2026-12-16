data "wazuh_cluster_nodes" "all" {}

resource "wazuh_cluster_reload" "all" {
  nodes_list = data.wazuh_cluster_nodes.all.names
  triggers   = { run = "1" }
}
