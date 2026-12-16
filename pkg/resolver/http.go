package resolver

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
)

// httpGet performs a mapped GET request and returns the response body and status code.
// It applies a small retry/backoff for transient network errors.
func (r *FederationResolver) httpGet(ctx context.Context, rawURL string) ([]byte, int, error) {
	mapped := r.mapURL(rawURL)
	allowPrivate := r.config != nil && r.config.AllowPrivateNetworks
	if err := validateFetchURL(mapped, allowPrivate); err != nil {
		return nil, 0, err
	}
	var cancel context.CancelFunc
	if r.config != nil && r.config.RequestTimeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, r.config.RequestTimeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", mapped, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to create request: %w", err)
	}
	retries := 3
	if r.config != nil && r.config.MaxRetries > 0 {
		retries = r.config.MaxRetries
	}
	resp, err := r.httpGetWithRetries(ctx, req, retries)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("failed to read response body: %w", err)
	}
	return body, resp.StatusCode, nil
}

// FetchWellKnownOpenIDFederation fetches the /.well-known/openid-federation
// document for the provided entity URL and returns the body and the final
// fetched URL (after joining the path). It uses the shared httpGet helper
// which applies URL mapping and retries.
func (r *FederationResolver) FetchWellKnownOpenIDFederation(ctx context.Context, entityID string) (string, string, error) {
	// Construct well-known URL properly to avoid double slashes
	u, err := url.Parse(entityID)
	if err != nil {
		return "", "", fmt.Errorf("failed to parse entity ID URL %s: %w", entityID, err)
	}
	u.Path = path.Join(u.Path, ".well-known", "openid-federation")
	wellKnownURL := u.String()

	body, status, err := r.httpGet(ctx, wellKnownURL)
	if err != nil {
		return "", wellKnownURL, fmt.Errorf("direct resolve request failed: %w", err)
	}

	if status != http.StatusOK {
		return "", wellKnownURL, fmt.Errorf("direct resolve failed with status %d: %s", status, safeResponseSnippet(body))
	}

	trimmed := strings.TrimSpace(string(body))
	if !looksLikeCompactJWT(trimmed) {
		return "", wellKnownURL, fmt.Errorf("direct resolve from %s did not return an entity statement JWT (%s)", wellKnownURL, safeResponseSnippet(body))
	}

	return trimmed, wellKnownURL, nil
}
