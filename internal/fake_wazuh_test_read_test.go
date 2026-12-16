package internal

import (
	"net/http"
	"regexp"
	"strings"
)

// The read-only endpoints of fakeWazuh (statistics, logs, inventories, MITRE,
// ...). Registered after the routes of fake_wazuh_test.go, so the catch-all
// GET at the end only answers what no other route does.

func init() {
	fakeOn("GET", "/cluster/local/info", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		ok(w, map[string]any{"node": "node01", "cluster": "wazuh", "type": "master"})
	})
	fakeOn("GET", "/manager/info", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		ok(w, map[string]any{"version": "v4.14.11", "type": "server", "path": "/var/ossec", "compilation_date": "2026-11-25"})
	})
	fakeOn("GET", "/cluster/([^/]+)/info", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, p []string) {
		ok(w, map[string]any{"version": "v5.0.0", "type": "master", "path": "/var/wazuh-manager", "node": p[1]})
	})
	status := func(f *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		f.m.mu.Lock()
		v5 := strings.HasPrefix(f.m.version, "5")
		f.m.mu.Unlock()
		if v5 {
			// Wazuh 5.0: an object per daemon and the node's ready flag.
			ok(w, map[string]any{
				"wazuh-manager-analysisd": map[string]any{"running": true, "ready": false},
				"wazuh-manager-remoted":   map[string]any{"running": true, "ready": true},
				"wazuh-manager-apid":      map[string]any{"running": true, "ready": true},
				"ready":                   false,
			})
			return
		}
		ok(w, map[string]any{"wazuh-analysisd": "running", "wazuh-remoted": "running", "wazuh-maild": "stopped"})
	}
	fakeOn("GET", "/manager/status", status)
	fakeOn("GET", "/cluster/[^/]+/status", status)
	fakeOn("GET", "/cluster/status", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		RespondJSON(200, map[string]any{"data": map[string]any{"enabled": "yes", "running": "yes"}, "error": 0})(w, nil)
	})
	fakeOn("GET", "/cluster/healthcheck", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		ok(w, map[string]any{"name": "node01", "info": map[string]any{"type": "master", "n_active_agents": 1}})
	})
	fakeOn("GET", "/cluster/local/config", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		ok(w, map[string]any{"name": "wazuh", "node_name": "node01", "key": "*****"})
	})
	fakeOn("GET", "/agents/summary/status", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		RespondJSON(200, map[string]any{"data": map[string]any{
			"connection":    map[string]any{"active": 2, "disconnected": 1, "never_connected": 3, "pending": 0, "total": 6},
			"configuration": map[string]any{"synced": 4, "not_synced": 2, "total": 6},
		}, "error": 0})(w, nil)
	})
	fakeOn("GET", "/agents/summary/os", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		ok(w, "ubuntu", "windows")
	})
	fakeOn("GET", "/(agents/summary|overview/agents)", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		RespondJSON(200, map[string]any{"data": map[string]any{"agents_os": map[string]any{"ubuntu": 2}}, "error": 0})(w, nil)
	})
	fakeOn("GET", "/security/users/me", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		ok(w, map[string]any{"id": 1, "username": "wazuh", "allow_run_as": true, "roles": []any{map[string]any{"id": 1, "name": "administrator"}}})
	})
	fakeOn("GET", "/security/users/me/policies", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		RespondJSON(200, map[string]any{"data": map[string]any{"agent:read": map[string]any{"agent:id:*": "allow"}, "rbac_mode": "white"}, "error": 0})(w, nil)
	})
	fakeOn("GET", "/manager/version/check", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		RespondJSON(200, map[string]any{"data": map[string]any{
			"current_version": "v4.14.10", "update_check": true, "last_check_date": "2026-12-16T00:00:00Z",
			"last_available_patch": map[string]any{"tag": "v4.14.11"}, "last_available_minor": map[string]any{}, "last_available_major": map[string]any{"tag": "v5.0.0"},
		}, "error": 0})(w, nil)
	})
	fakeOn("GET", "/manager/configuration/validation", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		ok(w, map[string]any{"name": "wazuh-manager", "status": "OK"})
	})
	fakeOn("GET", "/agents/(outdated|no_group)", func(f *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		var items []any
		for _, id := range sortedKeys(f.agents) {
			items = append(items, map[string]any{"id": id, "name": f.agents[id].Name})
		}
		ok(w, items...)
	})
	fakeOn("DELETE", "/agents/enrollment-tokens", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
		var purged []any
		for id, t := range f.tokens {
			if r.URL.Query().Get("status") == "all" || t["revoked"] == true {
				delete(f.tokens, id)
				purged = append(purged, id)
			}
		}
		ok(w, purged...)
	})
	fakeOn("PUT", "/security/user/revoke", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		RespondJSON(200, map[string]any{"message": "User tokens were successfully revoked", "error": 0})(w, nil)
	})

	// Catch-all for the remaining read endpoints of the JSON data sources.
	readOnly := regexp.MustCompile(`^/(syscollector|experimental|sca|ciscat|rootcheck|syscheck|agents/[0-9]+/(config|stats|daemons|group/is_sync)|agents/stats|agents/upgrade_result|tasks|groups/[^/]+/files$|manager|cluster|rules|decoders|lists|mitre|security/(actions|resources))`)
	fakeOn("GET", "/.*", func(_ *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
		if !readOnly.MatchString(r.URL.Path) {
			http.Error(w, "fakeWazuh: no route for "+r.URL.Path, http.StatusNotFound)
			return
		}
		if unpaged.MatchString(r.URL.Path) && r.URL.Query().Has("offset") {
			RespondJSON(400, map[string]any{"title": "Bad Request", "detail": "Extra query parameter(s) limit,offset not in spec"})(w, r)
			return
		}
		ok(w, map[string]any{"path": r.URL.Path, "query": r.URL.RawQuery})
	})
}
