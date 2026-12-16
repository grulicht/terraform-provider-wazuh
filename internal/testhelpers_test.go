package internal

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// MockServer is a fake Wazuh API: an httptest.Server that records every
// request and routes it to the handlers registered with On(). It answers the
// login (POST /security/user/authenticate) and the version (GET /) by itself;
// SetVersion picks the Wazuh version it reports (4.14.11 by default).
//
// Any request without a route gets 404 with a body naming it, which makes
// test failures actionable.
type MockServer struct {
	*httptest.Server

	mu       sync.Mutex
	requests []*RecordedRequest
	routes   []route
	version  string
	logins   int
	token    string
	// fallback serves the requests no route matched; it reports whether it
	// handled the request.
	fallback func(http.ResponseWriter, *http.Request) bool
}

// Fallback sets the handler of the requests no route matches (a stateful
// fake with its own routing).
func (m *MockServer) Fallback(h func(http.ResponseWriter, *http.Request) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fallback = h
}

// RecordedRequest is a request the provider sent to the mock.
type RecordedRequest struct {
	Method  string
	Path    string
	Query   string
	Body    []byte
	Headers http.Header
}

type route struct {
	method  string
	path    string
	handler http.HandlerFunc
}

// NewMockServer starts a mock Wazuh API and closes it with the test.
func NewMockServer(t *testing.T) *MockServer {
	t.Helper()
	m := &MockServer{version: "4.14.11", token: "token-1"}
	m.Server = httptest.NewServer(http.HandlerFunc(m.dispatch))
	t.Cleanup(m.Close)
	return m
}

// SetVersion sets the version GET / reports (e.g. "5.0.0").
func (m *MockServer) SetVersion(v string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.version = v
}

// RotateToken makes the mock refuse the current token with 401, as Wazuh
// does when it expires or a security change revokes it.
func (m *MockServer) RotateToken() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.token += "x"
}

// Logins counts the logins the provider made.
func (m *MockServer) Logins() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.logins
}

// On registers a handler for a method and an exact path.
func (m *MockServer) On(method, path string, handler http.HandlerFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.routes = append(m.routes, route{method: method, path: path, handler: handler})
}

// Requests returns the recorded requests in arrival order.
func (m *MockServer) Requests() []*RecordedRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]*RecordedRequest(nil), m.requests...)
}

// FindRequest returns the last recorded request matching method and path.
func (m *MockServer) FindRequest(method, path string) *RecordedRequest {
	reqs := m.Requests()
	for i := len(reqs) - 1; i >= 0; i-- {
		if reqs[i].Method == method && reqs[i].Path == path {
			return reqs[i]
		}
	}
	return nil
}

// CountRequests counts the recorded requests matching method and path.
func (m *MockServer) CountRequests(method, path string) int {
	n := 0
	for _, r := range m.Requests() {
		if r.Method == method && r.Path == path {
			n++
		}
	}
	return n
}

func (m *MockServer) dispatch(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))

	m.mu.Lock()
	m.requests = append(m.requests, &RecordedRequest{
		Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Body: body, Headers: r.Header.Clone(),
	})
	routes := append([]route(nil), m.routes...)
	version, token := m.version, m.token
	m.mu.Unlock()

	if r.Method == http.MethodPost && r.URL.Path == authenticatePath {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "wazuh" || pass != "wazuh" {
			RespondJSON(http.StatusUnauthorized, map[string]any{"title": "Unauthorized", "detail": "Invalid credentials", "error": 6000})(w, r)
			return
		}
		m.mu.Lock()
		m.logins++
		m.mu.Unlock()
		RespondJSON(http.StatusOK, map[string]any{"data": map[string]any{"token": token}, "error": 0})(w, r)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+token {
		RespondJSON(http.StatusUnauthorized, map[string]any{"title": "Unauthorized", "detail": "Invalid token", "error": 6001})(w, r)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/" {
		for _, rt := range routes {
			if rt.method == r.Method && rt.path == "/" {
				rt.handler(w, r)
				return
			}
		}
		RespondJSON(http.StatusOK, map[string]any{"data": map[string]any{"title": "Wazuh API REST", "api_version": version}, "error": 0})(w, r)
		return
	}

	for _, rt := range routes {
		if rt.method == r.Method && rt.path == r.URL.Path {
			rt.handler(w, r)
			return
		}
	}
	m.mu.Lock()
	fallback := m.fallback
	m.mu.Unlock()
	if fallback != nil && fallback(w, r) {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("MockServer: no route registered for " + r.Method + " " + r.URL.Path))
}

// RespondJSON writes status and body as JSON.
func RespondJSON(status int, body any) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
}

// RespondString writes status and a raw body.
func RespondString(status int, contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// RespondItems answers the Wazuh envelope with affected items.
func RespondItems(items ...any) http.HandlerFunc {
	return RespondJSON(http.StatusOK, itemsEnvelope(items...))
}

func itemsEnvelope(items ...any) map[string]any {
	if items == nil {
		items = []any{}
	}
	return map[string]any{
		"data": map[string]any{
			"affected_items": items, "total_affected_items": len(items),
			"total_failed_items": 0, "failed_items": []any{},
		},
		"message": "ok", "error": 0,
	}
}

// failedEnvelope is an answer where every item failed with code.
func failedEnvelope(code int, message string, ids ...string) map[string]any {
	return map[string]any{
		"data": map[string]any{
			"affected_items": []any{}, "total_affected_items": 0, "total_failed_items": len(ids),
			"failed_items": []any{map[string]any{"error": map[string]any{"code": code, "message": message}, "id": ids}},
		},
		"message": "failed", "error": 1,
	}
}

// DecodeJSON parses the recorded request body as JSON into v.
func (r *RecordedRequest) DecodeJSON(v any) error {
	if len(r.Body) == 0 {
		return io.EOF
	}
	return json.NewDecoder(strings.NewReader(string(r.Body))).Decode(v)
}

// queryValue returns one query parameter of a recorded request.
func (r *RecordedRequest) queryValue(name string) string {
	for _, kv := range strings.Split(r.Query, "&") {
		k, v, _ := strings.Cut(kv, "=")
		if k == name {
			return strings.ReplaceAll(v, "%2C", ",")
		}
	}
	return ""
}
