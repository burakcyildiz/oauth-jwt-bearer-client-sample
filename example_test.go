package oauthclient_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http"
	"time"

	oauthclient "github.com/burakcyildiz/oauth-jwt-bearer-client"
)

// This example shows the shape of real usage: construct one Client per
// IdP/service-account pair at startup, then reuse it for every
// downstream call. The Client handles token refresh internally, so
// callers never touch tokens directly.
func Example() {
	key, _ := rsa.GenerateKey(rand.Reader, 2048) // in production, load via ParseRSAPrivateKeyFromPEM

	client, err := oauthclient.New(oauthclient.Config{
		TokenURL:   "https://idp.example.com/oauth/v2/token",
		Audience:   "https://idp.example.com",
		Scope:      "openid api:read api:write",
		Issuer:     "service-account-id",
		Subject:    "service-account-id",
		KeyID:      "key-1",
		SigningKey: key,
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
	})
	if err != nil {
		fmt.Println("setup error:", err)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	_, err = client.Call(ctx, http.MethodGet, "https://api.example.com/v1/resource", nil)
	if err != nil {
		fmt.Println("call error:", err) // expected here: idp.example.com isn't real
	}
}
