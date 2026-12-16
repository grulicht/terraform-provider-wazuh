package internal

import (
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"
)

// The registries of the provider (fw_provider.go serves them).

var frameworkResources = []func() resource.Resource{
	// Agents and groups
	newAgentResource,
	newAgentGroupResource,
	newGroupResource,
	newGroupConfigurationResource,
	newAgentRestartResource,
	newAgentRestartGroupResource,
	newAgentReconnectResource,
	newAgentNodeRestartResource,
	newAgentUpgradeResource,
	newAgentUpgradeCustomResource,

	// RBAC
	newUserResource,
	newRoleResource,
	newPolicyResource,
	newSecurityRuleResource,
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
}

var frameworkDataSources = []func() datasource.DataSource{}
