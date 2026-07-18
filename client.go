// Package oauthclient implements the OAuth 2.0 JWT-Bearer grant
// (RFC 7523), the flow used for service-to-service authentication by
// identity providers such as Zitadel, Auth0, and Okta.
//
// A service holds an RSA private key registered with the IdP. To get
// an access token, it signs a short-lived JWT assertion with that key
// and exchanges it at the IdP's token endpoint. The IdP verifies the
// signature against the public key it has on file and returns a
// bearer token the service can then use to call downstream APIs.
package oauthclient

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Config holds everything needed to authenticate against the IdP.
type Config struct {
	// TokenURL is the IdP's token endpoint, e.g.
	// "https://idp.example.com/oauth/v2/token".
	TokenURL string

	// Audience is the intended audience of the token request. Most
	// JWT-bearer IdPs require this to be the IdP's own issuer URL or a
	// project/org identifier they assign.
	Audience string

	// Scope is the OAuth2 scope string requested.
	Scope string

	// Issuer and Subject identify the service account requesting the
	// token. For most JWT-bearer IdPs these are the same value: the
	// service account's user ID.
	Issuer  string
	Subject string

	// KeyID is the IdP-assigned identifier for SigningKey, sent in the
	// JWT header so the IdP knows which of its stored public keys to
	// verify the assertion against.
	KeyID string

	// SigningKey is the RSA private key used to sign the JWT assertion.
	SigningKey *rsa.PrivateKey

	// HTTPClient is used for both the token request and downstream API
	// calls made via Call. If nil, a client with a 10s timeout is
	// created. Callers needing different timeouts per environment
	// should set this explicitly rather than relying on the default.
	HTTPClient *http.Client
}

// Client is a thread-safe OAuth 2.0 JWT-Bearer client. Each Client
// owns its own token cache, so it can be constructed per IdP or
// per service account, and mocked cleanly in tests.
type Client struct {
	cfg Config

	mu     sync.RWMutex
	token  string
	expiry time.Time
}

// New constructs a Client from the given Config.
func New(cfg Config) (*Client, error) {
	if cfg.SigningKey == nil {
		return nil, fmt.Errorf("oauthclient: SigningKey is required")
	}
	if cfg.TokenURL == "" {
		return nil, fmt.Errorf("oauthclient: TokenURL is required")
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &Client{cfg: cfg}, nil
}

// AccessToken returns a valid bearer token, refreshing it if it's
// missing or within 5 minutes of expiry. Safe for concurrent use.
func (c *Client) AccessToken(ctx context.Context) (string, error) {
	if token, ok := c.cachedToken(); ok {
		return token, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// Re-check now that we hold the write lock, in case another
	// goroutine refreshed the token while we were waiting on it.
	if c.tokenValidLocked() {
		return c.token, nil
	}

	token, expiresIn, err := c.fetchToken(ctx)
	if err != nil {
		return "", fmt.Errorf("oauthclient: refreshing token: %w", err)
	}
	c.token = token
	c.expiry = time.Now().Add(time.Duration(expiresIn) * time.Second)
	return c.token, nil
}

func (c *Client) cachedToken() (string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.tokenValidLocked() {
		return c.token, true
	}
	return "", false
}

// httpClient returns cfg.HTTPClient, falling back to http.DefaultClient
// if the Client was constructed directly instead of via New (as some
// tests deliberately do). New always sets a timeout-bound client, so
// this fallback only matters for callers who build a Client by hand.
func (c *Client) httpClient() *http.Client {
	if c.cfg.HTTPClient != nil {
		return c.cfg.HTTPClient
	}
	return http.DefaultClient
}

// tokenValidLocked assumes the caller already holds c.mu (read or write).
func (c *Client) tokenValidLocked() bool {
	return c.token != "" && time.Now().Add(5*time.Minute).Before(c.expiry)
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int64  `json:"expires_in"`
}

func (c *Client) fetchToken(ctx context.Context) (string, int64, error) {
	assertion, err := c.signAssertion()
	if err != nil {
		return "", 0, fmt.Errorf("signing JWT assertion: %w", err)
	}

	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"scope":      {c.cfg.Scope},
		"assertion":  {assertion},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, fmt.Errorf("building token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("calling token endpoint: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("token endpoint returned status %d", resp.StatusCode)
	}

	var tr tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return "", 0, fmt.Errorf("decoding token response: %w", err)
	}
	return tr.AccessToken, tr.ExpiresIn, nil
}

func (c *Client) signAssertion() (string, error) {
	if c.cfg.SigningKey == nil {
		return "", fmt.Errorf("oauthclient: SigningKey is nil (construct Client via New, which validates this)")
	}

	now := time.Now()
	claims := jwt.MapClaims{
		"iss": c.cfg.Issuer,
		"sub": c.cfg.Subject,
		"aud": c.cfg.Audience,
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	}
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	t.Header["kid"] = c.cfg.KeyID
	return t.SignedString(c.cfg.SigningKey)
}

// ParseRSAPrivateKeyFromPEM loads a PEM-encoded PKCS1 RSA private key,
// the format most IdPs distribute service-account keys in.
func ParseRSAPrivateKeyFromPEM(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("oauthclient: no PEM block found in key material")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("oauthclient: parsing PKCS1 private key: %w", err)
	}
	return key, nil
}
