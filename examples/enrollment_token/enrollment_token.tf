resource "wazuh_enrollment_token" "web_tier" {
  address     = "wazuh.manager"
  ttl         = "12h"
  max_uses    = 50
  description = "web tier rollout"
}

output "enrollment_token" {
  value     = wazuh_enrollment_token.web_tier.token
  sensitive = true
}
