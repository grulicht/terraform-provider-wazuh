package internal

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

func init() {
	// Retries back off for milliseconds in unit tests; acceptance tests keep
	// the real delays (a Wazuh restart takes seconds).
	if os.Getenv("TF_ACC") != "" {
		return
	}
	retryBaseDelay = 10 * time.Millisecond
	waitInitialDelay = 0
	agentReadDelay = 10 * time.Millisecond
	waitPollInterval = 10 * time.Millisecond
	rateLimitMinDelay = 20 * time.Millisecond
}

// testProtoV5Factories runs the provider as Terraform sees it.
var testProtoV5Factories = map[string]func() (tfprotov5.ProviderServer, error){
	"wazuh": func() (tfprotov5.ProviderServer, error) {
		return NewProviderServer(context.Background())
	},
}

// mockProviderConfig is a provider block pointing at a MockServer.
func mockProviderConfig(m *MockServer) string {
	return fmt.Sprintf(`
provider "wazuh" {
  endpoint    = %q
  user        = "wazuh"
  password    = "wazuh"
  max_retries = 0
}
`, m.URL)
}

// mockProviderConfigV1 is the provider block v1.0.0 accepts (no max_retries).
func mockProviderConfigV1(m *MockServer) string {
	return fmt.Sprintf(`
provider "wazuh" {
  endpoint = %q
  user     = "wazuh"
  password = "wazuh"
}
`, m.URL)
}

// previousRelease is the last release served by SDKv2. Each resource is
// applied with it, then planned with this build: the plan has to be empty, or
// the migration changed the state or the plan of existing users.
var previousRelease = map[string]resource.ExternalProvider{
	"wazuh": {Source: "grulicht/wazuh", VersionConstraint: "1.0.0"},
}

// upgradeTest applies config with v1.0.0 and plans it with this build, which
// must plan nothing. v1.0.0 itself may plan changes after its own apply (it
// replaced a wazuh_agent without ip and read agent.conf as JSON on every
// plan); the fixed build must not.
func upgradeTest(t *testing.T, m *MockServer, config string, v1Drifts bool) {
	t.Helper()
	resource.Test(t, resource.TestCase{
		IsUnitTest: true,
		Steps: []resource.TestStep{
			{ExternalProviders: previousRelease, Config: mockProviderConfigV1(m) + config, ExpectNonEmptyPlan: v1Drifts},
			{
				ProtoV5ProviderFactories: testProtoV5Factories,
				Config:                   mockProviderConfigV1(m) + config,
				PlanOnly:                 true,
			},
		},
	})
}

// accPreCheck skips an acceptance test without a Wazuh server
// (WAZUH_ENDPOINT, WAZUH_USER, WAZUH_PASSWORD).
func accPreCheck(t *testing.T) {
	t.Helper()
	for _, v := range []string{"WAZUH_ENDPOINT", "WAZUH_USER", "WAZUH_PASSWORD"} {
		if os.Getenv(v) == "" {
			t.Skip(v + " must be set for acceptance tests")
		}
	}
	if os.Getenv("WAZUH_SKIP_SSL_VERIFY") == "" {
		t.Setenv("WAZUH_SKIP_SSL_VERIFY", "true")
	}
}

// accProvider is the provider block of the acceptance tests: everything
// comes from the WAZUH_* variables.
const accProvider = `provider "wazuh" {}
`

// accClient is a client for the acceptance tests' own checks.
func accClient(t *testing.T) *APIClient {
	t.Helper()
	c, err := newAPIClient(context.Background(), providerConfig{
		Endpoint: os.Getenv("WAZUH_ENDPOINT"), User: os.Getenv("WAZUH_USER"), Password: os.Getenv("WAZUH_PASSWORD"),
		SkipSSLVerify: true, MaxRetries: 5,
	})
	if err != nil {
		t.Fatalf("acceptance client: %v", err)
	}
	return c
}

// accMajor is the major version of the acceptance server.
func accMajor(t *testing.T) int {
	t.Helper()
	major, err := accClient(t).majorVersion(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return major
}

// accRequireWazuh4 skips a test of an API Wazuh 5.0 removed.
func accRequireWazuh4(t *testing.T) {
	t.Helper()
	if accMajor(t) >= 5 {
		t.Skip("the API was removed in Wazuh 5.0")
	}
}

// accRequireWazuh5 skips a test of an API added in Wazuh 5.0.
func accRequireWazuh5(t *testing.T) {
	t.Helper()
	if accMajor(t) < 5 {
		t.Skip("the API needs Wazuh 5.0")
	}
}
