package resolver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func buildFederationListURL(listEndpoint, entityType, trustMarked, trustMarkType, intermediate string) string {
	params := url.Values{}
	if entityType != "" {
		params.Add("entity_type", entityType)
	}
	if trustMarked != "" {
		params.Add("trust_marked", trustMarked)
	}
	if trustMarkType != "" {
		params.Add("trust_mark_type", trustMarkType)
	}
	if intermediate != "" {
		params.Add("intermediate", intermediate)
	}
	if len(params) == 0 {
		return listEndpoint
	}
	return listEndpoint + "?" + params.Encode()
}

func (r *FederationResolver) parseFederationListBody(body []byte) ([]string, error) {
	bodyStr := strings.TrimSpace(string(body))
	if strings.HasPrefix(bodyStr, "eyJ") {
		log.Printf("[RESOLVER] Federation list response is JWT, parsing...")
		entityIDs, err := r.parseFederationListJWT(bodyStr)
		if err != nil {
			log.Printf("[RESOLVER] Federation list JWT parsing failed: %v", err)
			return nil, fmt.Errorf("failed to parse federation list JWT: %w", err)
		}
		return entityIDs, nil
	}
	var entityIDs []string
	if err := json.Unmarshal(body, &entityIDs); err != nil {
		return nil, fmt.Errorf("failed to parse federation list response as JSON: %w", err)
	}
	return entityIDs, nil
}

func (r *FederationResolver) federationListAttempt(ctx context.Context, reqURL string) ([]string, error, bool) {
	req, err := http.NewRequestWithContext(ctx, "GET", reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create list request: %w", err), true
	}
	resp, err := r.httpClient.Do(req)
	if err != nil {
		retry := r.isRetryableError(err)
		return nil, fmt.Errorf("federation list request failed: %w", err), retry
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		retry := resp.StatusCode >= 500
		return nil, fmt.Errorf("federation list request failed with status %d: %s", resp.StatusCode, safeResponseSnippet(body)), retry
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read federation list response: %w", err), true
	}
	entityIDs, err := r.parseFederationListBody(body)
	if err != nil {
		return nil, err, true
	}
	return entityIDs, nil, false
}

func (r *FederationResolver) waitFederationListBackoff(ctx context.Context, attempt, maxRetries int) error {
	backoffDuration := time.Duration(1<<uint(attempt-1)) * time.Second
	log.Printf("[RESOLVER] Retrying federation list request in %v (attempt %d/%d)", backoffDuration, attempt+1, maxRetries+1)
	select {
	case <-ctx.Done():
		return fmt.Errorf("context cancelled during retry backoff: %w", ctx.Err())
	case <-time.After(backoffDuration):
		return nil
	}
}
