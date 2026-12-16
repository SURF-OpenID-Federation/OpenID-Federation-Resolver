package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"resolver/pkg/metrics"
)

func decodeListTrustAnchor(c *gin.Context) (string, bool) {
	trustAnchor := c.Query("trust_anchor")
	if trustAnchor == "" {
		metrics.RecordError("missing_trust_anchor", "federation_list")
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_request",
			"error_description": "Missing required parameter 'trust_anchor'",
		})
		return "", false
	}
	decodedTrustAnchor, err := url.QueryUnescape(trustAnchor)
	if err != nil {
		metrics.RecordError("invalid_trust_anchor", "federation_list")
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_request",
			"error_description": "Invalid trust anchor parameter",
		})
		return "", false
	}
	if !isKnownTrustAnchor(decodedTrustAnchor) {
		metrics.RecordError("unauthorized_trust_anchor", "federation_list")
		c.JSON(http.StatusForbidden, gin.H{
			"error":             "invalid_trust_anchor",
			"error_description": "The Trust Anchor cannot be found or used",
		})
		return "", false
	}
	return decodedTrustAnchor, true
}

func isNetworkUnreachableError(err error) bool {
	errMsg := strings.ToLower(err.Error())
	for _, snip := range []string{
		"connection refused", "no such host", "timeout", "network is unreachable",
		"connection reset", "dial tcp", "couldn't connect to server",
		"connection timed out", "network unreachable", "host unreachable",
	} {
		if strings.Contains(errMsg, snip) {
			return true
		}
	}
	return false
}

func writeFederationList(c *gin.Context, trustAnchor string, members []string, meta gin.H) {
	now := time.Now()
	c.JSON(http.StatusOK, gin.H{
		"iss":             trustAnchor,
		"sub":             trustAnchor,
		"iat":             now.Unix(),
		"exp":             now.Add(24 * time.Hour).Unix(),
		"federation_list": members,
		"metadata": gin.H{
			"federation_entity": meta,
		},
	})
}

func writeTAResolveError(c *gin.Context, decodedTrustAnchor string, err error) {
	metrics.RecordError("trust_anchor_resolution_failed", "federation_list")
	if isNetworkUnreachableError(err) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":   "Trust anchor is not reachable",
			"details": fmt.Sprintf("The trust anchor %s is not accessible from this resolver. Please ensure the trust anchor endpoint is network-reachable or use a different trust anchor.", decodedTrustAnchor),
		})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{
		"error":   "Failed to resolve trust anchor",
		"details": err.Error(),
	})
}
