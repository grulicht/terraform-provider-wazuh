package internal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// apiError is a Wazuh API answer with a status >= 300. Wazuh describes the
// problem in an RFC 7807 body ({"title", "detail", "remediation", "error"}),
// whose numeric "error" code is kept so callers can react to it.
type apiError struct {
	Method      string
	Path        string
	StatusCode  int
	Code        int
	Title       string
	Detail      string
	Remediation string
	Body        string
}

func newAPIError(method, path string, status int, body []byte) *apiError {
	e := &apiError{Method: method, Path: path, StatusCode: status, Body: strings.TrimSpace(string(body))}
	var problem struct {
		Title       string `json:"title"`
		Detail      string `json:"detail"`
		Remediation string `json:"remediation"`
		Error       int    `json:"error"`
	}
	if json.Unmarshal(body, &problem) == nil {
		e.Title, e.Detail, e.Remediation, e.Code = problem.Title, problem.Detail, problem.Remediation, problem.Error
	}
	return e
}

func (e *apiError) Error() string {
	msg := fmt.Sprintf("%s %s failed with status %d", e.Method, e.Path, e.StatusCode)
	switch {
	case e.Detail != "" || e.Title != "":
		msg += ": " + strings.TrimSpace(e.Title+": "+e.Detail)
		if e.Code != 0 {
			msg += fmt.Sprintf(" (Wazuh error %d)", e.Code)
		}
		if e.Remediation != "" {
			msg += ". " + e.Remediation
		}
	case e.Body != "":
		msg += ": " + e.Body
	}
	return msg
}

// notFoundCodes are the Wazuh error codes (framework/wazuh/core/exception.py)
// meaning the requested object does not exist: a file (1006, 1906), a rules,
// decoders or CDB list file (1415, 1503, 1802), an agent (1701), a group
// (1710), an agent's membership of a group (1734), a node (1730, 3022), an
// RBAC role, policy or security rule (4002, 4007, 4022), a relation between
// them (4010, 4016, 4024) or a user (5001).
var notFoundCodes = map[int]bool{
	1006: true, 1415: true, 1503: true, 1701: true, 1710: true, 1730: true, 1734: true, 1802: true, 1906: true,
	3022: true, 4002: true, 4007: true, 4010: true, 4016: true, 4022: true, 4024: true, 5001: true,
}

// isAPINotFound reports a 404, or an error whose Wazuh code means "does not
// exist". Read uses it to drop a resource that was deleted outside Terraform.
func isAPINotFound(err error) bool {
	var ae *apiError
	if !errors.As(err, &ae) {
		var we *wazuhError
		return errors.As(err, &we) && we.notFound()
	}
	if ae.StatusCode == http.StatusNotFound || notFoundCodes[ae.Code] {
		return true
	}
	text := strings.ToLower(ae.Title + " " + ae.Detail)
	return strings.Contains(text, "does not exist") || strings.Contains(text, "not found")
}

// wazuhResponse is the envelope of Wazuh API answers:
//
//	{"data": {"affected_items": [...], "total_affected_items": n,
//	          "total_failed_items": n, "failed_items": [...]},
//	 "message": "...", "error": 0}
//
// "error" is 0 when every item succeeded, 1 when some failed and 2 when all
// failed; HTTP answers 200 in every case.
type wazuhResponse[T any] struct {
	Data    wazuhData[T] `json:"data"`
	Message string       `json:"message"`
	Error   int          `json:"error"`
}

type wazuhData[T any] struct {
	AffectedItems      []T               `json:"affected_items"`
	TotalAffectedItems int64             `json:"total_affected_items"`
	TotalFailedItems   int64             `json:"total_failed_items"`
	FailedItems        []wazuhFailedItem `json:"failed_items"`
}

type wazuhFailedItem struct {
	Error struct {
		Code        int    `json:"code"`
		Message     string `json:"message"`
		Remediation string `json:"remediation"`
	} `json:"error"`
	ID []any `json:"id"`
}

// wazuhError describes the failed items of an answer with "error" != 0.
type wazuhError struct {
	Message string
	Failed  []wazuhFailedItem
}

func (e *wazuhError) Error() string {
	parts := make([]string, 0, len(e.Failed))
	for _, f := range e.Failed {
		ids := make([]string, 0, len(f.ID))
		for _, id := range f.ID {
			ids = append(ids, fmt.Sprint(id))
		}
		part := fmt.Sprintf("%s (Wazuh error %d)", f.Error.Message, f.Error.Code)
		if len(ids) > 0 {
			part = strings.Join(ids, ", ") + ": " + part
		}
		parts = append(parts, part)
	}
	msg := e.Message
	if msg == "" {
		msg = "the Wazuh API reported failed items"
	}
	if len(parts) == 0 {
		return msg
	}
	return msg + ": " + strings.Join(parts, "; ")
}

func (e *wazuhError) notFound() bool {
	if len(e.Failed) == 0 {
		return false
	}
	for _, f := range e.Failed {
		if !notFoundCodes[f.Error.Code] {
			return false
		}
	}
	return true
}

// failure returns the failed items as an error when the answer has any.
func (r *wazuhResponse[T]) failure() error {
	if r.Error == 0 && len(r.Data.FailedItems) == 0 {
		return nil
	}
	return &wazuhError{Message: r.Message, Failed: r.Data.FailedItems}
}

// doRequest sends an authenticated request and returns the body of a 2xx
// answer, or an *apiError.
func doRequest(ctx context.Context, c *APIClient, method, path string, query url.Values, contentType string, body []byte) ([]byte, error) {
	u := c.Endpoint + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var reader io.Reader = http.NoBody
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reader)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%s %s: reading the answer: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, newAPIError(method, path, resp.StatusCode, data)
	}
	return data, nil
}

// doJSON sends body (when not nil) as JSON and decodes the answer into out
// (when not nil).
func doJSON(ctx context.Context, c *APIClient, method, path string, query url.Values, body, out any) error {
	var payload []byte
	contentType := ""
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
		contentType = "application/json"
	}
	data, err := doRequest(ctx, c, method, path, query, contentType, payload)
	if err != nil {
		return err
	}
	if out == nil || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s %s: parsing the answer: %w", method, path, err)
	}
	return nil
}

// doWazuh is doJSON for the Wazuh envelope. It does not fail on failed items:
// callers decide with failure() whether a partial result is an error.
func doWazuh[T any](ctx context.Context, c *APIClient, method, path string, query url.Values, body any) (*wazuhResponse[T], error) {
	var out wazuhResponse[T]
	if err := doJSON(ctx, c, method, path, query, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// doWazuhStrict is doWazuh that fails when any item failed.
func doWazuhStrict[T any](ctx context.Context, c *APIClient, method, path string, query url.Values, body any) (*wazuhResponse[T], error) {
	out, err := doWazuh[T](ctx, c, method, path, query, body)
	if err != nil {
		return nil, err
	}
	if err := out.failure(); err != nil {
		return out, err
	}
	return out, nil
}

// listPageSize is the page size of listAll; 500 is the most Wazuh allows.
const listPageSize = 500

// listAll pages through a Wazuh list endpoint with offset/limit.
func listAll[T any](ctx context.Context, c *APIClient, path string, query url.Values) ([]T, error) {
	var all []T
	q := url.Values{}
	for k, v := range query {
		q[k] = v
	}
	for offset := 0; ; offset += listPageSize {
		q.Set("offset", strconv.Itoa(offset))
		q.Set("limit", strconv.Itoa(listPageSize))
		page, err := doWazuh[T](ctx, c, http.MethodGet, path, q, nil)
		if err != nil {
			return nil, err
		}
		if err := page.failure(); err != nil {
			return nil, err
		}
		all = append(all, page.Data.AffectedItems...)
		if len(page.Data.AffectedItems) == 0 || int64(len(all)) >= page.Data.TotalAffectedItems {
			return all, nil
		}
	}
}

// doRaw sends a raw body (XML, CDB list, ossec.conf) and returns the raw
// answer. A JSON answer with "error" != 0 is an error: Wazuh answers 200 when
// it refuses an upload.
func doRaw(ctx context.Context, c *APIClient, method, path string, query url.Values, contentType string, body []byte) ([]byte, error) {
	data, err := doRequest(ctx, c, method, path, query, contentType, body)
	if err != nil {
		return nil, err
	}
	if err := envelopeError(data); err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	return data, nil
}

// envelopeError returns the error of a JSON envelope with "error" != 0, or nil
// for anything else (including non-JSON content).
func envelopeError(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	// A body that is not an envelope is the content itself.
	var env wazuhResponse[json.RawMessage]
	if json.Unmarshal(trimmed, &env) == nil {
		return env.failure()
	}
	return nil
}

// joinIDs is the comma separated list Wazuh takes in agents_list, role_ids,
// ... query parameters.
func joinIDs(ids []string) string {
	return strings.Join(ids, ",")
}

// pathEscape escapes one path segment.
func pathEscape(s string) string { return url.PathEscape(s) }
