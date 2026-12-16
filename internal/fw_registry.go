package internal

import (
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/resource"
)

// The registries of the provider (fw_provider.go serves them).

var frameworkResources = []func() resource.Resource{
	// Agents and groups
	withIdentity(newAgentResource),
	newAgentGroupResource,
	withIdentity(newGroupResource),
	newGroupConfigurationResource,
	newAgentRestartResource,
	newAgentRestartGroupResource,
	newAgentReconnectResource,
	newAgentNodeRestartResource,
	newAgentUpgradeResource,
	newAgentUpgradeCustomResource,

	// RBAC
	withIdentity(newUserResource),
	withIdentity(newRoleResource),
	withIdentity(newPolicyResource),
	withIdentity(newSecurityRuleResource),
	newRoleUserResource,
	newPolicyRoleResource,
	newSecurityRuleRoleResource,
	newSecurityConfigResource,

	// Manager, cluster and ruleset
	newManagerConfigurationResource,
	newNodeConfigurationResource,
	newManagerRestartResource,
	newManagerAnalysisdReloadResource,
	newNodeRestartResource,
	newNodeAnalysisdReloadResource,
	newRuleResource,
	newDecoderResource,
	newCDBListResource,
	newEventResource,
	newActiveResponseResource,
	newLogtestResource,
	newRootcheckResource,
	newSyscheckResource,

	// Wazuh 5.0
	newEnrollmentTokenResource,
	newAgentReloadResource,
	newClusterReloadResource,
	newAgentVulnerabilityScanResource,
	newEnrollmentTokensPurgeResource,

	newAPITokensRevokeResource,
}

var frameworkDataSources = []func() datasource.DataSource{
	newAPIInfoDataSource,
	newAgentDataSource,
	newAgentsDataSource,
	newAgentKeyDataSource,
	newGroupsDataSource,
	newGroupConfigurationDataSource,
	func() datasource.DataSource { return newSecurityListDataSource("users", "users", "users") },
	func() datasource.DataSource { return newSecurityListDataSource("roles", "roles", "roles") },
	func() datasource.DataSource { return newSecurityListDataSource("policies", "policies", "policies") },
	func() datasource.DataSource {
		return newSecurityListDataSource("security_rules", "rules", "security rules")
	},
	func() datasource.DataSource { return newSecurityLookupDataSource("user", "users", "user") },
	func() datasource.DataSource { return newSecurityLookupDataSource("role", "roles", "role") },
	func() datasource.DataSource { return newSecurityLookupDataSource("policy", "policies", "policy") },
	newSecurityConfigDataSource,
	newClusterNodesDataSource,
	newConfigValidationDataSource,
	func() datasource.DataSource { return newRulesetListDataSource("rules", "rules", "rules") },
	func() datasource.DataSource { return newRulesetListDataSource("decoders", "decoders", "decoders") },
	func() datasource.DataSource { return newRulesetListDataSource("cdb_lists", "lists", "CDB lists") },
	newEnrollmentTokensDataSource,
	newManagerInfoDataSource,
	newManagerStatusDataSource,
	newClusterStatusDataSource,
	newAgentsSummaryDataSource,
	newCurrentUserDataSource,
	newManagerVersionCheckDataSource,
}

func init() {
	frameworkDataSources = append(frameworkDataSources, jsonDataSources()...)
}

var frameworkEphemeralResources = []func() ephemeral.EphemeralResource{
	newAPITokenEphemeral,
	newAgentKeyEphemeral,
	newEnrollmentTokenEphemeral,
}
