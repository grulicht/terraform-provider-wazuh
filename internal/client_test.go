package internal

import (
	"context"
	"net/http"
	"regexp"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

func testClient(t *testing.T, m *MockServer, retries int) *APIClient {
	t.Helper()
	c, err := newAPIClient(context.Background(), providerConfig{Endpoint: m.URL, User: "wazuh", Password: "wazuh", MaxRetries: retries})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestClient_RenewsExpiredToken: a 401 (token expired or revoked by a change
// of the security configuration) logs in again and repeats the request with
// its body.
func TestClient_RenewsExpiredToken(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	m.On("POST", "/groups", RespondJSON(200, map[string]any{"error": 0}))
	c := testClient(t, m, 0)
	m.RotateToken()
	if err := doJSON(context.Background(), c, http.MethodPost, "/groups", nil, map[string]string{"group_id": "x"}, nil); err != nil {
		t.Fatal(err)
	}
	if m.Logins() != 2 {
		t.Fatalf("logins = %d, want 2", m.Logins())
	}
	if req := m.FindRequest("POST", "/groups"); req == nil || string(req.Body) != `{"group_id":"x"}` {
		t.Fatalf("the repeated request lost its body: %+v", req)
	}
}

func TestClient_WrongCredentials(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	_, err := newAPIClient(context.Background(), providerConfig{Endpoint: m.URL, User: "wazuh", Password: "nope"})
	if err == nil || !regexp.MustCompile(`authentication as "wazuh" failed.*401.*Invalid credentials`).MatchString(err.Error()) {
		t.Fatalf("err = %v", err)
	}
}

// TestClient_RetriesDaemonsNotReady: a 500 with Wazuh error 1017 (the
// manager restarts) is retried for any method; any other 500 is not.
func TestClient_RetriesDaemonsNotReady(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	var calls atomic.Int32
	m.On("POST", "/groups", func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			RespondJSON(500, map[string]any{"title": "Wazuh Error", "detail": `Some Wazuh daemons are not ready yet in node "node01"`, "error": 1017})(w, r)
			return
		}
		RespondJSON(200, map[string]any{"error": 0})(w, r)
	})
	m.noCoverage = true
	m.On("PUT", "/broken", RespondJSON(500, map[string]any{"title": "Wazuh Error", "detail": "boom", "error": 1000}))
	m.On("GET", "/flaky", func(w http.ResponseWriter, r *http.Request) {
		if m.CountRequests("GET", "/flaky") == 1 {
			RespondJSON(500, map[string]any{"title": "Internal Server Error"})(w, r)
			return
		}
		RespondJSON(200, map[string]any{"error": 0})(w, r)
	})
	c := testClient(t, m, 3)
	if err := doJSON(context.Background(), c, http.MethodPost, "/groups", nil, map[string]string{"group_id": "x"}, nil); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatalf("calls = %d, want 3", calls.Load())
	}
	err := doJSON(context.Background(), c, http.MethodPut, "/broken", nil, nil, nil)
	if err == nil || m.CountRequests("PUT", "/broken") != 1 {
		t.Fatalf("a plain 500 was retried or not reported: err=%v calls=%d", err, m.CountRequests("PUT", "/broken"))
	}
	if !regexp.MustCompile(`status 500: Wazuh Error: boom \(Wazuh error 1000\)`).MatchString(err.Error()) {
		t.Fatalf("error text: %v", err)
	}
	if err := doJSON(context.Background(), c, http.MethodGet, "/flaky", nil, nil, nil); err != nil {
		t.Fatalf("a GET answered 500 was not retried: %v", err)
	}
}

func TestClient_RetriesRateLimit(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	var calls atomic.Int32
	m.On("POST", "/groups", func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			RespondJSON(429, map[string]any{"title": "Too Many Requests", "error": 6001})(w, r)
			return
		}
		RespondJSON(200, map[string]any{"error": 0})(w, r)
	})
	c := testClient(t, m, 2)
	if err := doJSON(context.Background(), c, http.MethodPost, "/groups", nil, map[string]string{}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestClient_FailedItems(t *testing.T) {
	t.Parallel()
	m := NewMockServer(t)
	m.On("DELETE", "/groups", RespondJSON(200, failedEnvelope(1710, "The group does not exist", "x")))
	c := testClient(t, m, 0)
	_, err := doWazuhStrict[any](context.Background(), c, http.MethodDelete, "/groups", values("groups_list", "x"), nil)
	if err == nil || !isAPINotFound(err) || !regexp.MustCompile(`x: The group does not exist \(Wazuh error 1710\)`).MatchString(err.Error()) {
		t.Fatalf("err = %v", err)
	}
}

// TestWazuh5_RemovedAPIs: the resources of APIs Wazuh 5.0 removed fail with
// an explanation instead of a 404.
func TestWazuh5_RemovedAPIs(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"wazuh_rule":                  "resource \"wazuh_rule\" \"x\" {\n filename = \"a.xml\"\n content = \"<group/>\"\n}",
		"wazuh_manager_configuration": `resource "wazuh_manager_configuration" "x" { configuration_xml = "<ossec_config/>" }`,
		"wazuh_manager_restart":       `resource "wazuh_manager_restart" "x" {}`,
		"wazuh_agent_reconnect":       `resource "wazuh_agent_reconnect" "x" {}`,
		"wazuh_logtest":               "resource \"wazuh_logtest\" \"x\" {\n log_format = \"syslog\"\n location = \"x\"\n event = \"x\"\n}",
	}
	for name, config := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := NewMockServer(t)
			m.SetVersion("5.0.0")
			unitSteps(t, resource.TestStep{
				Config:      mockProviderConfig(m) + config,
				ExpectError: regexp.MustCompile(name + ` requires Wazuh 4.x(.|\n)*Wazuh 5.0(.|\n)*server runs Wazuh 5.0.0`),
			})
		})
	}
}

func TestProvider_MissingSettings(t *testing.T) {
	t.Setenv("WAZUH_ENDPOINT", "https://wazuh.example.com:55000")
	unitSteps(t, resource.TestStep{
		Config:      `provider "wazuh" {}` + "\n" + `resource "wazuh_group" "g" { group_id = "x" }`,
		ExpectError: regexp.MustCompile(`Missing required argument|Missing Wazuh`),
	})
}
