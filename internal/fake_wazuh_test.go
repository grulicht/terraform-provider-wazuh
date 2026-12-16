package internal

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// fakeWazuh is a stateful stand-in for the parts of the Wazuh API the
// resources use: groups and their agent.conf, agents and their groups, the
// RBAC objects and their relations, the security configuration, the ruleset
// files and the configuration files. The action endpoints (restart, upgrade,
// ...) answer a generic success. It mimics Wazuh where it matters to the
// provider: errors as failed items with HTTP 200, a missing raw file as an
// envelope with error 1415, and stored XML re-indented.
type fakeWazuh struct {
	mu sync.Mutex
	m  *MockServer

	groups      map[string]string // name -> agent.conf
	agents      map[string]*fakeAgent
	nextAgent   int
	users       map[int64]*fakeSecurity
	roles       map[int64]*fakeSecurity
	policies    map[int64]*fakeSecurity
	rules       map[int64]*fakeSecurity
	nextSec     int64
	config      map[string]any
	files       map[string]string // "rules/<dir>/<name>" -> content
	managerConf string
	nodeConf    map[string]string
	tokens      map[string]map[string]any // enrollment tokens
	nextToken   int
}

type fakeAgent struct {
	ID, Name, IP, Key string
	Groups            []string
}

type fakeSecurity struct {
	ID         int64
	Name       string
	Password   string
	AllowRunAs bool
	Body       any
	Links      []int64 // roles of a user, policies of a role
	Rules      []int64 // security rules of a role
}

func newFakeWazuh(m *MockServer) *fakeWazuh {
	f := &fakeWazuh{
		groups: map[string]string{"default": "<agent_config></agent_config>"}, agents: map[string]*fakeAgent{},
		nextAgent: 1, users: map[int64]*fakeSecurity{}, roles: map[int64]*fakeSecurity{},
		policies: map[int64]*fakeSecurity{}, rules: map[int64]*fakeSecurity{}, nextSec: 100,
		config: map[string]any{"auth_token_exp_timeout": 900, "rbac_mode": "white"},
		files:  map[string]string{}, nodeConf: map[string]string{"node01": "<ossec_config/>"},
		tokens: map[string]map[string]any{},
	}
	f.m = m
	m.Fallback(f.serve)
	return f
}

type fakeRoute struct {
	method string
	re     *regexp.Regexp
	h      func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, p []string)
}

var fakeRoutes []fakeRoute

func fakeOn(method, pattern string, h func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, p []string)) {
	fakeRoutes = append(fakeRoutes, fakeRoute{method, regexp.MustCompile("^" + pattern + "$"), h})
}

func (f *fakeWazuh) serve(w http.ResponseWriter, r *http.Request) bool {
	for _, rt := range fakeRoutes {
		if rt.method != r.Method {
			continue
		}
		if p := rt.re.FindStringSubmatch(r.URL.Path); p != nil {
			f.mu.Lock()
			defer f.mu.Unlock()
			rt.h(f, w, r, p)
			return true
		}
	}
	return false
}

func ok(w http.ResponseWriter, items ...any) { RespondItems(items...)(w, nil) }

func failed(w http.ResponseWriter, code int, msg string, ids ...string) {
	RespondJSON(http.StatusOK, failedEnvelope(code, msg, ids...))(w, nil)
}

func ids(r *http.Request, name string) []string {
	v := r.URL.Query().Get(name)
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

func jsonBody(r *http.Request) map[string]any {
	var b map[string]any
	_ = json.NewDecoder(r.Body).Decode(&b)
	return b
}

// reindent stores XML the way Wazuh does: every line indented anew.
func reindent(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i, l := range lines {
		lines[i] = "  " + strings.TrimSpace(l)
	}
	return strings.Join(lines, "\n") + "\n"
}

func init() {
	// --- groups ---
	fakeOn("POST", "/groups", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
		name := fmt.Sprint(jsonBody(r)["group_id"])
		if _, exists := f.groups[name]; exists {
			RespondJSON(400, map[string]any{"title": "Bad Request", "detail": "The group already exists", "error": 1711})(w, r)
			return
		}
		f.groups[name] = "<agent_config></agent_config>"
		RespondJSON(200, map[string]any{"message": "Group '" + name + "' created.", "error": 0})(w, r)
	})
	fakeOn("GET", "/groups", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
		var items []any
		if ids(r, "groups_list") == nil {
			for _, g := range sortedKeys(f.groups) {
				if strings.Contains(g, r.URL.Query().Get("search")) {
					items = append(items, map[string]any{"name": g, "count": 0, "configSum": "abc", "mergedSum": "def"})
				}
			}
			ok(w, items...)
			return
		}
		for _, g := range ids(r, "groups_list") {
			if _, exists := f.groups[g]; exists {
				items = append(items, map[string]any{"name": g, "count": 0})
			} else {
				failed(w, 1710, "The group does not exist", g)
				return
			}
		}
		ok(w, items...)
	})
	fakeOn("DELETE", "/groups", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
		for _, g := range ids(r, "groups_list") {
			if _, exists := f.groups[g]; !exists {
				failed(w, 1710, "The group does not exist", g)
				return
			}
			delete(f.groups, g)
			for _, a := range f.agents {
				a.Groups = without(a.Groups, g)
			}
		}
		ok(w, ids(r, "groups_list"))
	})
	fakeOn("PUT", "/groups/([^/]+)/configuration", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, p []string) {
		if _, exists := f.groups[p[1]]; !exists {
			RespondJSON(404, map[string]any{"title": "Not Found", "detail": "The group does not exist", "error": 1710})(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		f.groups[p[1]] = reindent(string(b))
		RespondJSON(200, map[string]any{"message": "Agent configuration was successfully updated", "error": 0})(w, r)
	})
	fakeOn("GET", "/groups/([^/]+)/configuration", func(f *fakeWazuh, w http.ResponseWriter, _ *http.Request, p []string) {
		if _, exists := f.groups[p[1]]; !exists {
			failed(w, 1710, "The group does not exist", p[1])
			return
		}
		ok(w, map[string]any{"filters": map[string]any{}, "config": map[string]any{}})
	})
	fakeOn("GET", "/groups/([^/]+)/files/agent.conf", func(f *fakeWazuh, w http.ResponseWriter, _ *http.Request, p []string) {
		conf, exists := f.groups[p[1]]
		if !exists {
			failed(w, 1710, "The group does not exist", p[1])
			return
		}
		RespondString(200, "text/plain", conf)(w, nil)
	})

	fakeOn("GET", "/groups/([^/]+)/agents", func(f *fakeWazuh, w http.ResponseWriter, _ *http.Request, p []string) {
		var items []any
		for _, id := range sortedKeys(f.agents) {
			if contains(f.agents[id].Groups, p[1]) {
				items = append(items, map[string]any{"id": id})
			}
		}
		ok(w, items...)
	})

	// --- agents ---
	fakeOn("POST", "/agents/insert", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
		b := jsonBody(r)
		id, _ := b["id"].(string)
		if id == "" {
			id = fmt.Sprintf("%03d", f.nextAgent)
			f.nextAgent++
		}
		key, _ := b["key"].(string)
		if key == "" {
			key = "generated-key-" + id
		}
		ip, _ := b["ip"].(string)
		if ip == "" {
			ip = "any"
		}
		f.agents[id] = &fakeAgent{ID: id, Name: fmt.Sprint(b["name"]), IP: ip, Key: key, Groups: []string{"default"}}
		RespondJSON(200, map[string]any{"data": map[string]any{"id": id, "key": key}, "error": 0})(w, r)
	})
	fakeOn("GET", "/agents", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
		want := ids(r, "agents_list")
		var items []any
		for _, id := range sortedKeys(f.agents) {
			if len(want) > 0 && !contains(want, id) {
				continue
			}
			a := f.agents[id]
			items = append(items, map[string]any{
				"id": a.ID, "name": a.Name, "ip": a.IP, "registerIP": a.IP, "status": "never_connected",
				"manager": "wazuh-manager", "version": "", "node_name": "node01", "group": a.Groups,
			})
		}
		if len(want) > 0 && len(items) == 0 {
			failed(w, 1701, "Agent does not exist", want...)
			return
		}
		ok(w, items...)
	})
	fakeOn("DELETE", "/agents", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
		for _, id := range ids(r, "agents_list") {
			if _, exists := f.agents[id]; !exists {
				failed(w, 1701, "Agent does not exist", id)
				return
			}
			delete(f.agents, id)
		}
		ok(w, ids(r, "agents_list"))
	})
	fakeOn("GET", "/agents/([0-9]+)/key", func(f *fakeWazuh, w http.ResponseWriter, _ *http.Request, p []string) {
		a, exists := f.agents[p[1]]
		if !exists {
			failed(w, 1701, "Agent does not exist", p[1])
			return
		}
		ok(w, map[string]any{"id": a.ID, "key": a.Key})
	})
	fakeOn("PUT", "/agents/([0-9]+)/group/([^/]+)", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, p []string) {
		a, exists := f.agents[p[1]]
		if !exists {
			failed(w, 1701, "Agent does not exist", p[1])
			return
		}
		if r.URL.Query().Get("force_single_group") == "true" {
			a.Groups = nil
		}
		if !contains(a.Groups, p[2]) {
			a.Groups = append(a.Groups, p[2])
		}
		RespondJSON(200, map[string]any{"message": "Agent assigned", "error": 0})(w, r)
	})
	fakeOn("DELETE", "/agents/([0-9]+)/group/([^/]+)", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, p []string) {
		if a, exists := f.agents[p[1]]; exists {
			a.Groups = without(a.Groups, p[2])
		}
		RespondJSON(200, map[string]any{"message": "Agent removed", "error": 0})(w, r)
	})
	fakeOn("PUT", "/agents/group", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
		g := r.URL.Query().Get("group_id")
		for _, id := range ids(r, "agents_list") {
			if a, exists := f.agents[id]; exists && !contains(a.Groups, g) {
				a.Groups = append(a.Groups, g)
			}
		}
		ok(w, ids(r, "agents_list"))
	})
	fakeOn("DELETE", "/agents/group", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
		g := r.URL.Query().Get("group_id")
		for _, id := range ids(r, "agents_list") {
			if a, exists := f.agents[id]; exists {
				a.Groups = without(a.Groups, g)
			}
		}
		ok(w, ids(r, "agents_list"))
	})

	// --- RBAC ---
	for _, coll := range []string{"users", "roles", "policies", "rules"} {
		coll := coll
		store := func(f *fakeWazuh) map[int64]*fakeSecurity {
			return map[string]map[int64]*fakeSecurity{"users": f.users, "roles": f.roles, "policies": f.policies, "rules": f.rules}[coll]
		}
		idParam := map[string]string{"users": "user_ids", "roles": "role_ids", "policies": "policy_ids", "rules": "rule_ids"}[coll]
		fakeOn("POST", "/security/"+coll, func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
			b := jsonBody(r)
			name := fmt.Sprint(b["name"])
			if coll == "users" {
				name = fmt.Sprint(b["username"])
			}
			for _, s := range store(f) {
				if s.Name == name {
					failed(w, 4005, "Name already in use", name)
					return
				}
			}
			s := &fakeSecurity{ID: f.nextSec, Name: name, Body: b["policy"]}
			if coll == "rules" {
				s.Body = b["rule"]
			}
			if coll == "users" {
				s.Password = fmt.Sprint(b["password"])
			}
			f.nextSec++
			store(f)[s.ID] = s
			ok(w, f.securityItem(coll, s))
		})
		fakeOn("GET", "/security/"+coll, func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
			want := ids(r, idParam)
			search := r.URL.Query().Get("search")
			var items []any
			for _, id := range sortedSecIDs(store(f)) {
				s := store(f)[id]
				if len(want) > 0 && !contains(want, strconv.FormatInt(id, 10)) {
					continue
				}
				if search != "" && !strings.Contains(s.Name, search) {
					continue
				}
				items = append(items, f.securityItem(coll, s))
			}
			if len(want) > 0 && len(items) == 0 {
				failed(w, map[string]int{"users": 5001, "roles": 4002, "policies": 4007, "rules": 4022}[coll], "does not exist", want...)
				return
			}
			ok(w, items...)
		})
		fakeOn("PUT", "/security/"+coll+"/([0-9]+)", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, p []string) {
			id, _ := strconv.ParseInt(p[1], 10, 64)
			s, exists := store(f)[id]
			if !exists {
				failed(w, 4002, "does not exist", p[1])
				return
			}
			b := jsonBody(r)
			if v, has := b["name"]; has {
				s.Name = fmt.Sprint(v)
			}
			if v, has := b["password"]; has {
				s.Password = fmt.Sprint(v)
			}
			for _, k := range []string{"policy", "rule"} {
				if v, has := b[k]; has {
					s.Body = v
				}
			}
			ok(w, f.securityItem(coll, s))
		})
		fakeOn("DELETE", "/security/"+coll, func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
			for _, raw := range ids(r, idParam) {
				id, _ := strconv.ParseInt(raw, 10, 64)
				if _, exists := store(f)[id]; !exists {
					failed(w, 4002, "does not exist", raw)
					return
				}
				delete(store(f), id)
			}
			ok(w, ids(r, idParam))
		})
	}
	fakeOn("PUT", "/security/users/([0-9]+)/run_as", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, p []string) {
		id, _ := strconv.ParseInt(p[1], 10, 64)
		u, exists := f.users[id]
		if !exists {
			failed(w, 5001, "User does not exist", p[1])
			return
		}
		u.AllowRunAs = r.URL.Query().Get("allow_run_as") == "true"
		ok(w, f.securityItem("users", u))
	})
	link := func(method, pattern, param string, owner func(f *fakeWazuh) map[int64]*fakeSecurity, list func(s *fakeSecurity) *[]int64) {
		fakeOn(method, pattern, func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, p []string) {
			id, _ := strconv.ParseInt(p[1], 10, 64)
			s, exists := owner(f)[id]
			if !exists {
				failed(w, 4002, "does not exist", p[1])
				return
			}
			l := list(s)
			for _, raw := range ids(r, param) {
				n, _ := strconv.ParseInt(raw, 10, 64)
				if method == "POST" && !containsInt(*l, n) {
					*l = append(*l, n)
				}
				if method == "DELETE" {
					*l = withoutInt(*l, n)
				}
			}
			ok(w, f.securityItem("x", s))
		})
	}
	users := func(f *fakeWazuh) map[int64]*fakeSecurity { return f.users }
	roles := func(f *fakeWazuh) map[int64]*fakeSecurity { return f.roles }
	links := func(s *fakeSecurity) *[]int64 { return &s.Links }
	ruleLinks := func(s *fakeSecurity) *[]int64 { return &s.Rules }
	link("POST", "/security/users/([0-9]+)/roles", "role_ids", users, links)
	link("DELETE", "/security/users/([0-9]+)/roles", "role_ids", users, links)
	link("POST", "/security/roles/([0-9]+)/policies", "policy_ids", roles, links)
	link("DELETE", "/security/roles/([0-9]+)/policies", "policy_ids", roles, links)
	link("POST", "/security/roles/([0-9]+)/rules", "rule_ids", roles, ruleLinks)
	link("DELETE", "/security/roles/([0-9]+)/rules", "rule_ids", roles, ruleLinks)

	fakeOn("GET", "/security/config", func(f *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		RespondJSON(200, map[string]any{"data": f.config, "error": 0})(w, nil)
	})
	fakeOn("PUT", "/security/config", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
		for k, v := range jsonBody(r) {
			f.config[k] = v
		}
		RespondJSON(200, map[string]any{"message": "Configuration was successfully updated", "error": 0})(w, r)
	})
	fakeOn("DELETE", "/security/config", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
		f.config = map[string]any{"auth_token_exp_timeout": 900, "rbac_mode": "white"}
		RespondJSON(200, map[string]any{"message": "Default configuration restored", "error": 0})(w, r)
	})

	// --- ruleset files ---
	for _, kind := range []string{"rules", "decoders", "lists"} {
		kind := kind
		key := func(r *http.Request, name string) string {
			return kind + "/" + r.URL.Query().Get("relative_dirname") + "/" + name
		}
		fakeOn("PUT", "/"+kind+"/files/([^/]+)", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, p []string) {
			k := key(r, p[1])
			if _, exists := f.files[k]; exists && r.URL.Query().Get("overwrite") != "true" {
				failed(w, 1905, "File could not be uploaded, it already exists", p[1])
				return
			}
			b, _ := io.ReadAll(r.Body)
			f.files[k] = string(b)
			ok(w, p[1])
		})
		fakeOn("GET", "/"+kind+"/files/([^/]+)", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, p []string) {
			content, exists := f.files[key(r, p[1])]
			if !exists {
				failed(w, 1415, "Rule file not found", p[1])
				return
			}
			RespondString(200, "text/plain", content)(w, nil)
		})
		fakeOn("DELETE", "/"+kind+"/files/([^/]+)", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, p []string) {
			k := key(r, p[1])
			if _, exists := f.files[k]; !exists {
				failed(w, 1906, "File does not exist", p[1])
				return
			}
			delete(f.files, k)
			ok(w, p[1])
		})
	}

	// --- configuration files ---
	fakeOn("PUT", "/manager/configuration", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
		b, _ := io.ReadAll(r.Body)
		f.managerConf = reindent(string(b))
		ok(w, "manager")
	})
	fakeOn("GET", "/manager/configuration", func(f *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		RespondString(200, "application/xml", f.managerConf)(w, nil)
	})
	fakeOn("PUT", "/cluster/([^/]+)/configuration", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, p []string) {
		b, _ := io.ReadAll(r.Body)
		f.nodeConf[p[1]] = reindent(string(b))
		ok(w, p[1])
	})
	fakeOn("GET", "/cluster/([^/]+)/configuration", func(f *fakeWazuh, w http.ResponseWriter, _ *http.Request, p []string) {
		conf, exists := f.nodeConf[p[1]]
		if !exists {
			RespondJSON(404, map[string]any{"title": "Not Found", "detail": "Node does not exist", "error": 3022})(w, nil)
			return
		}
		RespondString(200, "application/xml", conf)(w, nil)
	})

	// --- cluster, ruleset listings, enrollment tokens ---
	fakeOn("GET", "/cluster/nodes", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		ok(w, map[string]any{"name": "node01", "type": "master", "version": "4.14.11", "ip": "10.0.0.1"},
			map[string]any{"name": "node02", "type": "worker", "version": "4.14.11", "ip": "10.0.0.2"})
	})
	fakeOn("GET", "/cluster/configuration/validation", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		RespondJSON(200, map[string]any{"data": map[string]any{
			"affected_items": []any{map[string]any{"name": "node01", "status": "OK"}}, "total_affected_items": 1,
			"failed_items":       []any{map[string]any{"error": map[string]any{"code": 1908, "message": "Error validating configuration"}, "id": []string{"node02"}}},
			"total_failed_items": 1,
		}, "message": "Validation was successfully checked in some nodes", "error": 1})(w, nil)
	})
	fakeOn("GET", "/(rules|decoders|lists)", func(_ *fakeWazuh, w http.ResponseWriter, r *http.Request, p []string) {
		item := map[string]any{"filename": "local_" + p[1] + ".xml", "relative_dirname": "etc/" + p[1], "status": "enabled"}
		if p[1] == "rules" {
			item["id"] = 100001
			item["level"] = 5
			item["description"] = "local rule"
			item["groups"] = []string{"local", "syslog"}
		} else {
			item["name"] = "local"
		}
		if fn := r.URL.Query().Get("filename"); fn != "" && fn != item["filename"] {
			ok(w)
			return
		}
		ok(w, item)
	})
	fakeOn("POST", "/agents/enrollment-tokens", func(f *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
		b := jsonBody(r)
		f.nextToken++
		id := fmt.Sprintf("tok-%d", f.nextToken)
		t := map[string]any{"id": id, "address": b["address"], "expires": "2027-01-15T00:00:00+00:00", "max_uses": 0, "uses": 0, "revoked": false, "description": ""}
		if v, has := b["max_uses"]; has {
			t["max_uses"] = v
		}
		if v, has := b["description"]; has {
			t["description"] = v
		}
		f.tokens[id] = t
		RespondJSON(200, map[string]any{"data": map[string]any{"token": "secret-" + id, "id": id, "address": b["address"], "expires": t["expires"], "pin_hex": "ab12"}, "error": 0})(w, r)
	})
	fakeOn("GET", "/agents/enrollment-tokens", func(f *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		items := make([]any, 0, len(f.tokens))
		for _, id := range sortedKeys(f.tokens) {
			items = append(items, f.tokens[id])
		}
		ok(w, items...)
	})
	fakeOn("DELETE", "/agents/enrollment-tokens/([^/]+)", func(f *fakeWazuh, w http.ResponseWriter, _ *http.Request, p []string) {
		if t, exists := f.tokens[p[1]]; exists {
			t["revoked"] = true
		}
		ok(w, p[1])
	})

	// --- one-off actions: a generic success ---
	for _, a := range []struct{ method, pattern string }{
		{"PUT", "/agents/restart"},
		{"PUT", "/agents/[0-9]+/restart"},
		{"PUT", "/agents/group/[^/]+/restart"},
		{"PUT", "/agents/reconnect"},
		{"PUT", "/agents/node/[^/]+/restart"},
		{"PUT", "/manager/restart"},
		{"PUT", "/manager/analysisd/reload"},
		{"PUT", "/cluster/restart"},
		{"PUT", "/cluster/analysisd/reload"},
		{"POST", "/events"},
		{"PUT", "/active-response"},
		{"PUT", "/rootcheck"},
		{"PUT", "/syscheck"},
		{"DELETE", "/rootcheck/[0-9]+"},
		{"DELETE", "/syscheck/[0-9]+"},
		{"DELETE", "/logtest/sessions/.+"},
		{"PUT", "/agents/reload"},
		{"PUT", "/agents/[0-9]+/reload"},
		{"PUT", "/agents/group/[^/]+/reload"},
		{"PUT", "/cluster/reload"},
		{"PUT", "/agents/scan/vulnerability"},
	} {
		fakeOn(a.method, a.pattern, func(_ *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
			items := ids(r, "agents_list")
			if items == nil {
				items = []string{"001"}
			}
			anyItems := make([]any, len(items))
			for i, s := range items {
				anyItems[i] = s
			}
			ok(w, anyItems...)
		})
	}
	fakeOn("GET", "/(rootcheck|syscheck)/[0-9]+", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		RespondJSON(200, map[string]any{"data": map[string]any{"affected_items": []any{map[string]any{"x": 1}}, "total_affected_items": 7, "total_failed_items": 0, "failed_items": []any{}}, "message": "findings", "error": 0})(w, nil)
	})
	for _, p := range []string{"/agents/upgrade", "/agents/upgrade_custom"} {
		fakeOn("PUT", p, func(_ *fakeWazuh, w http.ResponseWriter, r *http.Request, _ []string) {
			agents := ids(r, "agents_list")
			items := make([]any, 0, len(agents))
			for i, id := range agents {
				items = append(items, map[string]any{"agent": id, "task_id": i + 1})
			}
			ok(w, items...)
		})
	}
	fakeOn("PUT", "/logtest", func(_ *fakeWazuh, w http.ResponseWriter, _ *http.Request, _ []string) {
		RespondJSON(200, map[string]any{"error": 0, "data": map[string]any{
			"token": "abc123", "messages": []string{"WARNING: (7309): Session initialized"},
			"output": map[string]any{"rule": map[string]any{"id": "5715", "level": 3}}, "alert": true, "codemsg": 1,
		}})(w, nil)
	})
}

func (f *fakeWazuh) securityItem(coll string, s *fakeSecurity) map[string]any {
	item := map[string]any{"id": s.ID, "name": s.Name}
	switch coll {
	case "users":
		item = map[string]any{"id": s.ID, "username": s.Name, "allow_run_as": s.AllowRunAs, "roles": nonNil(s.Links)}
	case "roles":
		item["policies"] = nonNil(s.Links)
		item["rules"] = nonNil(s.Rules)
		item["users"] = []int64{}
	case "policies":
		item["policy"] = s.Body
	case "rules":
		item["rule"] = s.Body
	}
	return item
}

func nonNil(l []int64) []int64 {
	if l == nil {
		return []int64{}
	}
	return l
}

func contains(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}

func containsInt(l []int64, n int64) bool {
	for _, v := range l {
		if v == n {
			return true
		}
	}
	return false
}

func without(l []string, s string) []string {
	out := []string{}
	for _, v := range l {
		if v != s {
			out = append(out, v)
		}
	}
	return out
}

func withoutInt(l []int64, n int64) []int64 {
	out := []int64{}
	for _, v := range l {
		if v != n {
			out = append(out, v)
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedSecIDs(m map[int64]*fakeSecurity) []int64 {
	keys := make([]int64, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}
