package resolver

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"
)

func (r *FederationResolver) httpGetWithRetries(ctx context.Context, req *http.Request, retries int) (*http.Response, error) {
	var resp *http.Response
	var err error
	for attempt := 0; attempt < retries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resp, err = r.httpClient.Do(req)
		if err == nil {
			return resp, nil
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		log.Printf("[RESOLVER] httpGet attempt %d/%d failed: %v", attempt+1, retries, err)
		backoff := time.Duration(100*(1<<attempt)) * time.Millisecond
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, fmt.Errorf("request failed after %d retries: %w", retries, err)
}
