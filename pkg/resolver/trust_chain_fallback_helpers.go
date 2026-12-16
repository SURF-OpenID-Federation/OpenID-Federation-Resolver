package resolver

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func trustChainFallbackClaims(topClaims map[string]interface{}, requestedEntity string) (reqEntityNorm, topSub, topTA string, err error) {
	reqEntityNorm = normalizeEntityID(requestedEntity)
	topSub, ok := topClaims["sub"].(string)
	if !ok {
		return "", "", "", fmt.Errorf("no sub claim in top-level response")
	}
	topTA, ok = topClaims["trust_anchor"].(string)
	if !ok {
		return "", "", "", fmt.Errorf("no trust_anchor claim in top-level response")
	}
	if normalizeEntityID(topSub) != reqEntityNorm {
		return "", "", "", fmt.Errorf("top-level sub (%s) does not match requested entity (%s)", topSub, requestedEntity)
	}
	return reqEntityNorm, topSub, topTA, nil
}

func (r *FederationResolver) fetchTrustChainFallbackStatement(ctx context.Context, topTA, requestedEntity string) (string, string, map[string]interface{}, error) {
	resolveURL := fmt.Sprintf("%s/resolve?sub=%s", topTA, url.QueryEscape(requestedEntity))
	resolveURL = r.mapURL(resolveURL)
	if err := validateFetchURL(resolveURL, r.config != nil && r.config.AllowPrivateNetworks); err != nil {
		return "", "", nil, err
	}
	log.Printf("[DEBUG] Trying direct TA resolve fallback: %s", resolveURL)
	req, err := http.NewRequestWithContext(ctx, "GET", resolveURL, nil)
	if err != nil {
		return "", "", nil, fmt.Errorf("failed to create fallback request: %w", err)
	}
	req.Header.Set("Accept", "application/entity-statement+jwt, application/jwt, */*")
	resp, err := r.httpClient.Do(req)
	if err != nil {
		log.Printf("[WARN] TA fallback resolve failed: %v", err)
		return "", "", nil, fmt.Errorf("fallback resolve failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", nil, fmt.Errorf("failed to read fallback response: %w", err)
	}
	snippet := string(body)
	if len(snippet) > 512 {
		snippet = snippet[:512]
	}
	log.Printf("[DEBUG] TA fallback response status=%d snippet=%s", resp.StatusCode, snippet)
	if resp.StatusCode != http.StatusOK {
		return "", "", nil, fmt.Errorf("fallback resolve returned status %d", resp.StatusCode)
	}
	stmt := strings.TrimSpace(string(body))
	claims, err := claimsMapFromJWT(stmt)
	if err != nil {
		log.Printf("[WARN] Failed to parse fallback JWT: %v", err)
		return "", "", nil, fmt.Errorf("failed to parse fallback statement: %w", err)
	}
	return stmt, resolveURL, claims, nil
}

func (r *FederationResolver) assembleTrustChainFallback(ctx context.Context, requestedEntity, topTA, resolveURL, stmt string, claims map[string]interface{}, reqEntityNorm string) ([]CachedEntityStatement, error) {
	iss, _ := claims["iss"].(string)
	sub, _ := claims["sub"].(string)
	if normalizeEntityID(iss) != normalizeEntityID(topTA) || normalizeEntityID(sub) != reqEntityNorm {
		log.Printf("[WARN] Fallback statement has unexpected iss/sub (iss=%s sub=%s)", iss, sub)
		return nil, fmt.Errorf("fallback statement has wrong issuer/subject")
	}
	subordinate := &CachedEntityStatement{
		EntityID:     sub,
		Statement:    stmt,
		ParsedClaims: claims,
		Issuer:       iss,
		Subject:      sub,
		TrustAnchor:  topTA,
		CachedAt:     time.Now(),
		ExpiresAt:    time.Now().Add(time.Hour),
		FetchedFrom:  resolveURL,
		Validated:    false,
	}
	taStmt, err := r.tryDirectResolve(ctx, topTA)
	if err != nil {
		log.Printf("[WARN] Failed to get TA statement: %v", err)
		if selfSigned, err2 := r.ResolveEntity(ctx, requestedEntity, requestedEntity, false); err2 == nil && selfSigned != nil {
			return []CachedEntityStatement{*selfSigned, *subordinate}, nil
		}
		return []CachedEntityStatement{*subordinate}, nil
	}
	if selfSigned, err2 := r.ResolveEntity(ctx, requestedEntity, requestedEntity, false); err2 == nil && selfSigned != nil {
		leafKey := normalizeEntityID(selfSigned.Issuer) + " " + normalizeEntityID(selfSigned.Subject)
		subordinateKey := normalizeEntityID(subordinate.Issuer) + " " + normalizeEntityID(subordinate.Subject)
		taKey := normalizeEntityID(taStmt.Issuer) + " " + normalizeEntityID(taStmt.Subject)
		if leafKey != subordinateKey && leafKey != taKey {
			return []CachedEntityStatement{*selfSigned, *subordinate, *taStmt}, nil
		}
		return []CachedEntityStatement{*subordinate, *taStmt}, nil
	}
	return []CachedEntityStatement{*subordinate, *taStmt}, nil
}
