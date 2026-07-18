package oauthclient

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating test key: %v", err)
	}
	return key
}

func TestSignAssertion_ClaimsAndHeader(t *testing.T) {
	c := &Client{cfg: Config{
		Issuer:     "test-issuer",
		Subject:    "test-subject",
		Audience:   "https://idp.example.com",
		KeyID:      "key-123",
		SigningKey: testKey(t),
	}}

	assertion, err := c.signAssertion()
	if err != nil {
		t.Fatalf("signAssertion() error = %v", err)
	}

	parsed, _, err := jwt.NewParser().ParseUnverified(assertion, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("parsing signed assertion: %v", err)
	}

	claims := parsed.Claims.(jwt.MapClaims)
	if claims["iss"] != "test-issuer" {
		t.Errorf("iss = %v, want test-issuer", claims["iss"])
	}
	if claims["sub"] != "test-subject" {
		t.Errorf("sub = %v, want test-subject", claims["sub"])
	}
	if parsed.Header["kid"] != "key-123" {
		t.Errorf("kid = %v, want key-123", parsed.Header["kid"])
	}
	if parsed.Header["alg"] != "RS256" {
		t.Errorf("alg = %v, want RS256", parsed.Header["alg"])
	}
}

func TestSignAssertion_NilKeyReturnsErrorNotPanic(t *testing.T) {
	c := &Client{cfg: Config{Issuer: "test-issuer"}} // SigningKey deliberately left nil

	_, err := c.signAssertion()
	if err == nil {
		t.Fatal("signAssertion() error = nil, want an error for a nil SigningKey")
	}
}

func TestAccessToken_UsesCacheUntilNearExpiry(t *testing.T) {
	c := &Client{
		cfg:    Config{},
		token:  "cached-token",
		expiry: time.Now().Add(30 * time.Minute),
	}

	// fetchToken would fail here since cfg.TokenURL is empty; if
	// AccessToken tries to refresh instead of using the cache, this
	// test fails loudly, catching a caching regression.
	got, err := c.AccessToken(context.Background())
	if err != nil {
		t.Fatalf("AccessToken() error = %v", err)
	}
	if got != "cached-token" {
		t.Errorf("AccessToken() = %v, want cached-token (should not have refreshed)", got)
	}
}

func TestAccessToken_RefreshesWhenNearExpiry(t *testing.T) {
	c := &Client{
		cfg: Config{
			TokenURL:   "http://127.0.0.1:0", // deliberately unreachable
			HTTPClient: &http.Client{Timeout: time.Second},
			SigningKey: testKey(t), // needed so the failure we're testing for is the network call, not the now-guarded nil-key error
		},
		token:  "stale-token",
		expiry: time.Now().Add(1 * time.Minute), // inside the 5-minute refresh window
	}

	_, err := c.AccessToken(context.Background())
	if err == nil {
		t.Fatal("AccessToken() error = nil, want an error from the failed refresh attempt")
	}
}
