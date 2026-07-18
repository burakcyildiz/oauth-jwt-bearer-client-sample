package oauthclient

import (
	"context"
	"fmt"
	"io"
	"net/http"
)

// APIError is returned when a downstream call succeeds at the
// transport level but the API responds with a non-2xx status. It
// keeps the status code and body available to the caller
type APIError struct {
	StatusCode int
	Body       []byte
}

func (e *APIError) Error() string {
	return fmt.Sprintf("downstream API returned status %d: %s", e.StatusCode, e.Body)
}

// Call makes an authenticated request against a downstream API,
// attaching the client's cached bearer token (refreshing it first if
// it's missing or near expiry).
func (c *Client) Call(ctx context.Context, method, url string, body io.Reader) ([]byte, error) {
	token, err := c.AccessToken(ctx)
	if err != nil {
		return nil, fmt.Errorf("oauthclient: getting access token: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, fmt.Errorf("oauthclient: building request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("oauthclient: calling %s: %w", url, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("oauthclient: reading response body: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{StatusCode: resp.StatusCode, Body: respBody}
	}
	return respBody, nil
}
