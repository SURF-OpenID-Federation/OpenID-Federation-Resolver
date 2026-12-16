package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"resolver/pkg/metrics"
	"resolver/pkg/resolver"
)

func decodeTrustChainEntityID(c *gin.Context) (string, bool) {
	entityID := strings.TrimPrefix(c.Param("entityId"), "/")
	decodedEntityID, err := url.QueryUnescape(entityID)
	if err != nil {
		metrics.RecordError("invalid_entity_id", "resolve_trust_chain")
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid entity ID"})
		return "", false
	}
	return decodedEntityID, true
}

func resolveTrustChainForAnchor(ctx context.Context, c *gin.Context, decodedEntityID, trustAnchor string, forceRefresh, rawResponse bool, start time.Time) (*resolver.CachedTrustChain, error, bool) {
	decodedTrustAnchor, uerr := url.QueryUnescape(trustAnchor)
	if uerr != nil {
		metrics.RecordError("invalid_trust_anchor", "resolve_trust_chain")
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid trust anchor"})
		return nil, nil, true
	}
	trustChain, err := fedResolver.ResolveTrustChainWithAnchor(ctx, decodedEntityID, decodedTrustAnchor, forceRefresh)
	log.Printf("[RESOLVER] Resolved trust chain for %s via trust anchor %s, chain: %v", decodedEntityID, decodedTrustAnchor, trustChain)
	if err == nil && !rawResponse {
		if fedResolver.IsAuthorizedForTrustAnchor(decodedTrustAnchor) {
			signedResponse, signErr := fedResolver.CreateSignedTrustChainResponseWithContext(ctx, trustChain, decodedTrustAnchor)
			if signErr == nil {
				duration := time.Since(start)
				metrics.RecordTrustChainDiscovery(decodedEntityID, trustAnchor, "success", duration)
				c.Header("Content-Type", "application/resolve-response+jwt")
				c.String(http.StatusOK, signedResponse)
				return nil, nil, true
			}
			log.Printf("[RESOLVER] Failed to create signed response for %s: %v", decodedEntityID, signErr)
		} else {
			log.Printf("[RESOLVER] Not authorized to sign for trust anchor %s — returning raw JSON response", decodedTrustAnchor)
		}
	} else if rawResponse {
		log.Printf("[RESOLVER] raw=true requested; returning raw JSON response for %s", decodedEntityID)
	}
	return trustChain, err, false
}

func writeTrustChainError(c *gin.Context, decodedEntityID, trustAnchor string, err error, duration time.Duration) {
	if err == nil {
		err = fmt.Errorf("empty trust chain")
	}
	metrics.RecordTrustChainDiscovery(decodedEntityID, trustAnchor, "error", duration)
	metrics.RecordError("trust_chain_resolution_failed", "resolve_trust_chain")
	status := http.StatusNotFound
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		status = http.StatusGatewayTimeout
	}
	c.JSON(status, gin.H{
		"error":   "Failed to resolve trust chain",
		"details": err.Error(),
	})
}
