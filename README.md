# oauth-jwt-bearer-client

A small, dependency-light Go client for the OAuth 2.0 JWT-Bearer grant
(RFC 7523): the flow identity providers like Zitadel, Auth0, and Okta
use for service-to-service authentication. A service signs a
short-lived JWT with a private key registered against the IdP,
exchanges it for a bearer token, and uses that token to call
downstream APIs.

## Where this came from

This is a generalized, sanitized version of a token client I built and
ran in production, originally integrating with Zitadel as part of an
identity migration for a HIPAA-aligned healthcare platform. The
original is under NDA, so this version keeps the integration pattern
(JWT-bearer auth against a third-party IdP, then authenticated calls
to a downstream API) and strips out anything specific to that
business: no domain models, no company auth-scheme special-casing, no
PHI-adjacent code paths.

I also cleaned up a few things I'd do differently if I were writing it
again today.

## Layout

- `client.go` — token acquisition and caching (`Client`, `Config`).
- `call.go` — `Client.Call`, an authenticated request against a
  downstream API using the cached token.
- `client_test.go` — unit tests covering assertion signing and cache
  behavior, no network required.
- `example_test.go` — a runnable `Example` showing intended usage.

## Usage

```go
client, err := oauthclient.New(oauthclient.Config{
    TokenURL:   "https://idp.example.com/oauth/v2/token",
    Audience:   "https://idp.example.com",
    Scope:      "openid api:read api:write",
    Issuer:     "service-account-id",
    Subject:    "service-account-id",
    KeyID:      "key-1",
    SigningKey: signingKey, // load via oauthclient.ParseRSAPrivateKeyFromPEM
})
if err != nil {
    log.Fatal(err)
}

body, err := client.Call(ctx, http.MethodGet, "https://api.example.com/v1/resource", nil)
```
