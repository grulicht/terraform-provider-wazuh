package internal

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// APIClient is the Wazuh server API client every resource and data source
// shares. Requests go through authTransport, which logs in with the
// configured user, sends the JWT and logs in again when Wazuh answers 401
// (the token expired after auth_token_exp_timeout, or a change of the
// security configuration revoked it), and through retryTransport.
type APIClient struct {
	Endpoint   string
	HTTPClient *http.Client

	auth *authTransport

	versionOnce sync.Once
	version     string
	versionErr  error
}

// providerConfig is the provider block with the environment defaults applied
// (see frameworkProvider.Configure).
type providerConfig struct {
	Endpoint       string
	User           string
	Password       string
	SkipSSLVerify  bool
	CACertFile     string
	CustomHeaders  map[string]string
	MaxRetries     int
	RequestTimeout string
}

// newAPIClient builds the client and logs in once, so a wrong endpoint or
// wrong credentials fail at provider configuration.
func newAPIClient(ctx context.Context, cfg providerConfig) (*APIClient, error) {
	tlsConfig := &tls.Config{
		InsecureSkipVerify: cfg.SkipSSLVerify, //nolint:gosec // opt-in for self-signed certificates
		MinVersion:         tls.VersionTLS12,
	}
	if cfg.CACertFile != "" {
		pem, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("reading ca_cert_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca_cert_file %s holds no PEM certificate", cfg.CACertFile)
		}
		tlsConfig.RootCAs = pool
	}

	var base http.RoundTripper = &http.Transport{
		// Honor HTTP_PROXY / HTTPS_PROXY / NO_PROXY like http.DefaultTransport.
		Proxy:           http.ProxyFromEnvironment,
		TLSClientConfig: tlsConfig,
	}
	if len(cfg.CustomHeaders) > 0 {
		base = &headerTransport{next: base, headers: cfg.CustomHeaders}
	}

	var requestTimeout time.Duration
	if cfg.RequestTimeout != "" {
		var err error
		if requestTimeout, err = time.ParseDuration(cfg.RequestTimeout); err != nil {
			return nil, fmt.Errorf("invalid request_timeout %q: %w", cfg.RequestTimeout, err)
		}
	}
	retry := &retryTransport{next: base, maxRetries: cfg.MaxRetries, timeout: requestTimeout}

	endpoint := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	auth := &authTransport{
		next:     retry,
		login:    &http.Client{Transport: retry},
		endpoint: endpoint,
		user:     cfg.User,
		password: cfg.Password,
	}
	client := &APIClient{
		Endpoint:   endpoint,
		HTTPClient: &http.Client{Transport: auth},
		auth:       auth,
	}
	if _, err := auth.currentToken(ctx); err != nil {
		return nil, err
	}
	return client, nil
}

// headerTransport adds the provider's custom_headers to every request (e.g.
// for an authenticating proxy in front of the Wazuh API).
type headerTransport struct {
	next    http.RoundTripper
	headers map[string]string
}

func (t *headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	for k, v := range t.headers {
		req.Header.Set(k, v)
	}
	return t.next.RoundTrip(req)
}

const authenticatePath = "/security/user/authenticate"

// authTransport sends the JWT and renews it once when Wazuh answers 401.
type authTransport struct {
	next     http.RoundTripper
	login    *http.Client
	endpoint string
	user     string
	password string

	mu    sync.Mutex
	token string
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Path, authenticatePath) {
		return t.next.RoundTrip(req)
	}
	token, err := t.currentToken(req.Context())
	if err != nil {
		return nil, err
	}
	resp, err := t.next.RoundTrip(withBearer(req, token))
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	// The body is only sent again when it can be replayed.
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		return resp, nil
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	token, err = t.renewToken(req.Context(), token)
	if err != nil {
		return nil, err
	}
	retry := withBearer(req, token)
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		retry.Body = body
	}
	return t.next.RoundTrip(retry)
}

func withBearer(req *http.Request, token string) *http.Request {
	r := req.Clone(req.Context())
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

func (t *authTransport) currentToken(ctx context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token != "" {
		return t.token, nil
	}
	token, err := t.authenticate(ctx)
	if err != nil {
		return "", err
	}
	t.token = token
	return token, nil
}

// renewToken logs in again unless another request already replaced the token
// that was refused.
func (t *authTransport) renewToken(ctx context.Context, refused string) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token != "" && t.token != refused {
		return t.token, nil
	}
	token, err := t.authenticate(ctx)
	if err != nil {
		return "", err
	}
	t.token = token
	return token, nil
}

func (t *authTransport) authenticate(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint+authenticatePath, http.NoBody)
	if err != nil {
		return "", fmt.Errorf("building the authentication request: %w", err)
	}
	req.SetBasicAuth(t.user, t.password)

	resp, err := t.login.Do(req)
	if err != nil {
		return "", fmt.Errorf("authenticating against %s: %w", t.endpoint, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("reading the authentication response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("authentication as %q failed: %w", t.user, newAPIError(http.MethodPost, authenticatePath, resp.StatusCode, body))
	}

	var result struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
		Error int `json:"error"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", fmt.Errorf("parsing the authentication response: %w", err)
	}
	if result.Error != 0 || result.Data.Token == "" {
		return "", fmt.Errorf("authentication as %q failed: %s", t.user, string(body))
	}
	return result.Data.Token, nil
}

// ServerVersion returns the API version Wazuh reports on GET / (for example
// "4.14.11" or "5.0.0"). It is read once per provider configuration.
func (c *APIClient) ServerVersion(ctx context.Context) (string, error) {
	c.versionOnce.Do(func() {
		var resp struct {
			Data struct {
				APIVersion string `json:"api_version"`
			} `json:"data"`
		}
		if err := doJSON(ctx, c, http.MethodGet, "/", nil, nil, &resp); err != nil {
			c.versionErr = fmt.Errorf("reading the Wazuh API version: %w", err)
			return
		}
		c.version = strings.TrimPrefix(resp.Data.APIVersion, "v")
	})
	return c.version, c.versionErr
}

// majorVersion is the major part of ServerVersion (4 or 5).
func (c *APIClient) majorVersion(ctx context.Context) (int, error) {
	v, err := c.ServerVersion(ctx)
	if err != nil {
		return 0, err
	}
	major, _, _ := strings.Cut(v, ".")
	n, err := strconv.Atoi(major)
	if err != nil {
		return 0, fmt.Errorf("unexpected Wazuh API version %q", v)
	}
	return n, nil
}
