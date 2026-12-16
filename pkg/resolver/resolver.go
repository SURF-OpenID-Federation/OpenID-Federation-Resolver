package resolver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	cache "resolver/pkg/cache"

	"github.com/golang-jwt/jwt/v5"
	"github.com/harrykodden/keymanager"
)

// JWK represents a JSON Web Key
type JWK struct {
	KeyType     string `json:"kty"`
	Use         string `json:"use,omitempty"`
	KeyID       string `json:"kid,omitempty"`
	Algorithm   string `json:"alg,omitempty"`
	Modulus     string `json:"n,omitempty"`
	Exponent    string `json:"e,omitempty"`
	Curve       string `json:"crv,omitempty"`
	XCoordinate string `json:"x,omitempty"`
	YCoordinate string `json:"y,omitempty"`
}

// JWKSet represents a JSON Web Key Set
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

func NewFederationResolver(config *Config) (*FederationResolver, error) {
	// Default constructor uses keymanager.NewDefaultKeyManager()
	km, err := keymanager.NewDefaultKeyManager()
	if err != nil {
		return nil, err
	}
	return NewFederationResolverWithKeyManager(config, km)
}

// NewFederationResolverWithKeyManager creates a resolver using the provided KeyManager.
func NewFederationResolverWithKeyManager(config *Config, km keymanager.AdvancedKeyManager) (*FederationResolver, error) {
	resolver := &FederationResolver{
		config:            config,
		entityCache:       cache.NewLimitedCache("entity_statements", cacheLimit(config)),
		chainCache:        cache.NewLimitedCache("trust_chains", cacheLimit(config)),
		negativeCache:     cache.NewLimitedCache("unresolvable_entities", cacheLimit(config)),
		cachedEntities:    make(map[string]*CachedEntityStatement),
		registeredAnchors: make(map[string]*TrustAnchorRegistration),
		registryPath:      "",
		httpClient:        newSafeHTTPClient(config),
	}
	if config != nil {
		resolver.registryPath = strings.TrimSpace(config.RegistryPath)
		if config.SkipTLSVerify {
			log.Printf("WARNING: SKIP_TLS_VERIFY enabled — outbound TLS certificates are not verified")
		}
		if config.AllowPrivateNetworks {
			log.Printf("WARNING: ALLOW_PRIVATE_NETWORKS enabled — SSRF destination checks are disabled")
		}
	}

	// Initialize default KeyProvider
	resolver.KeyProvider = &DefaultKeyProvider{r: resolver}
	// Assign provided KeyManager
	resolver.KeyManager = km

	// Initialize resolver keys if signing is enabled
	if config.EnableSigning {
		if err := resolver.InitializeResolverKeys(); err != nil {
			log.Printf("Warning: Failed to initialize resolver keys: %v", err)
		}
	}

	if err := resolver.loadRegistry(); err != nil {
		log.Printf("Warning: failed to load trust-anchor registry: %v", err)
	}

	log.Printf("Federation resolver initialized with %d trust anchors", len(config.TrustAnchors))
	return resolver, nil
}

func cacheLimit(config *Config) int {
	if config == nil || config.CacheMaxEntries < 0 {
		return 0
	}
	return config.CacheMaxEntries
}

// EntityID is this resolver's federation Entity Identifier (iss/sub on well-known).
func (r *FederationResolver) EntityID() string {
	if r == nil || r.config == nil {
		return ""
	}
	return strings.TrimRight(strings.TrimSpace(r.config.ResolverEntityID), "/")
}

// ResolveEntity resolves an entity using the federation resolver, trying multiple methods
func (r *FederationResolver) resolveTimeout() time.Duration {
	if r.config != nil && r.config.RequestTimeout > 0 {
		return r.config.RequestTimeout
	}
	return 20 * time.Second
}

// federationProbeTimeout is the budget for a single TA /resolve call so a
// hung endpoint cannot consume the whole handler deadline.
func (r *FederationResolver) federationProbeTimeout() time.Duration {
	const probe = 5 * time.Second
	if r.config != nil && r.config.RequestTimeout > 0 && r.config.RequestTimeout < probe {
		return r.config.RequestTimeout
	}
	return probe
}

func isContextError(err error) bool {
	return err != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded))
}

func (r *FederationResolver) isConfiguredTrustAnchor(id string) bool {
	if r.config == nil {
		return false
	}
	n := normalizeEntityID(id)
	for _, ta := range r.config.TrustAnchors {
		if normalizeEntityID(ta) == n {
			return true
		}
	}
	return false
}

func (r *FederationResolver) ResolveEntity(ctx context.Context, entityID, trustAnchor string, forceRefresh bool) (*CachedEntityStatement, error) {
	return r.entityInflight.Do(ctx, fmt.Sprintf("e:%s:%s:%t", entityID, trustAnchor, forceRefresh), r.resolveTimeout(), func(ctx context.Context) (*CachedEntityStatement, error) {
		return r.resolveEntity(ctx, entityID, trustAnchor, forceRefresh)
	})
}

func (r *FederationResolver) resolveEntity(ctx context.Context, entityID, trustAnchor string, forceRefresh bool) (*CachedEntityStatement, error) {
	log.Printf("[RESOLVER] Resolving entity %s via trust anchor %s", entityID, trustAnchor)
	if !forceRefresh {
		if err := r.getUnresolvable(entityID); err != nil {
			return nil, err
		}
	}
	cacheKey := fmt.Sprintf("%s:%s", entityID, trustAnchor)
	if !forceRefresh {
		if statement, ok := r.cachedEntityIfFresh(cacheKey, entityID, trustAnchor); ok {
			return statement, nil
		}
	}
	if entityID == trustAnchor || r.entityIsConfiguredTrustAnchor(entityID) {
		return r.resolveTrustAnchorEntity(ctx, entityID, trustAnchor, cacheKey, forceRefresh)
	}
	return r.resolveViaFederationOrDirect(ctx, entityID, trustAnchor, cacheKey, forceRefresh)
}

// Try federation resolve endpoint
func (r *FederationResolver) tryFederationResolve(ctx context.Context, entityID, trustAnchor string) (*CachedEntityStatement, error) {
	// Build federation resolve URL
	resolveURL := fmt.Sprintf("%s/resolve?sub=%s&trust_anchor=%s",
		trustAnchor,
		url.QueryEscape(entityID),
		url.QueryEscape(trustAnchor))

	// Map URL for internal Docker networking
	resolveURL = r.mapURL(resolveURL)
	if err := validateFetchURL(resolveURL, r.config != nil && r.config.AllowPrivateNetworks); err != nil {
		return nil, err
	}

	log.Printf("[RESOLVER] Trying federation resolve: %s", resolveURL)

	probeCtx, cancel := context.WithTimeout(ctx, r.federationProbeTimeout())
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, "GET", resolveURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	// Request entity statements/JWTs explicitly
	req.Header.Set("Accept", "application/entity-statement+jwt, application/jwt, */*")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("federation resolve request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("federation resolve failed with status %d: %s", resp.StatusCode, safeResponseSnippet(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read federation resolve response: %w", err)
	}

	resolveResponse := strings.TrimSpace(string(body))
	log.Printf("[RESOLVER] Federation resolve successful, response length: %d", len(resolveResponse))

	statement := resolveResponse
	if strings.Count(resolveResponse, ".") == 2 {
		if leaf := extractLeafJWTFromResolveResponse(resolveResponse, entityID); leaf != "" {
			log.Printf("[RESOLVER] Extracted leaf entity-statement from resolve-response for %s", entityID)
			statement = leaf
		} else if header, _, herr := ParseJWTParts(resolveResponse); herr == nil {
			if th, ok := header["typ"].(string); ok && th == "resolve-response+jwt" {
				log.Printf("[RESOLVER] resolve-response has no leaf statement; falling back to direct fetch for %s", entityID)
				return r.tryDirectResolve(ctx, entityID)
			}
		}
	}

	return r.parseEntityStatementWithContext(ctx, entityID, statement, resolveURL, trustAnchor)
}

// Try direct well-known endpoint
func (r *FederationResolver) tryDirectResolve(ctx context.Context, entityID string) (*CachedEntityStatement, error) {
	log.Printf("[RESOLVER] Trying direct resolve for %s", entityID)
	statement, fetchedFrom, err := r.FetchWellKnownOpenIDFederation(ctx, entityID)
	if err != nil {
		return nil, err
	}
	log.Printf("[RESOLVER] Direct resolve successful, statement length: %d", len(statement))
	return r.parseEntityStatementWithContext(ctx, entityID, statement, fetchedFrom, "")
}

// ResolveEntityAny resolves an entity using the federation resolver, trying all trust anchors
func (r *FederationResolver) ResolveEntityAny(ctx context.Context, entityID string, forceRefresh bool) (*CachedEntityStatement, error) {
	return r.entityInflight.Do(ctx, fmt.Sprintf("any:%s:%t", entityID, forceRefresh), r.resolveTimeout(), func(ctx context.Context) (*CachedEntityStatement, error) {
		return r.resolveEntityAny(ctx, entityID, forceRefresh)
	})
}

func (r *FederationResolver) resolveEntityAny(ctx context.Context, entityID string, forceRefresh bool) (*CachedEntityStatement, error) {
	log.Printf("[RESOLVER] Resolving entity %s via any trust anchor", entityID)
	if !forceRefresh {
		if err := r.getUnresolvable(entityID); err != nil {
			return nil, err
		}
	}
	cacheKey := fmt.Sprintf("%s:any", entityID)
	if !forceRefresh {
		if statement, ok := r.cachedEntityIfFresh(cacheKey, entityID, "any"); ok {
			return statement, nil
		}
	}
	if r.isConfiguredTrustAnchor(entityID) {
		return r.resolveConfiguredTADirect(ctx, entityID, cacheKey)
	}
	statement, fedErrs, err := r.resolveViaAnyTrustAnchor(ctx, entityID, cacheKey)
	if err != nil {
		return nil, err
	}
	if statement != nil {
		return statement, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	log.Printf("[RESOLVER] Trust-anchor /resolve exhausted, trying direct resolution once for %s", entityID)
	statement, err = r.tryDirectResolve(ctx, entityID)
	if err == nil {
		log.Printf("[RESOLVER] Direct resolution successful for %s", entityID)
		r.cacheResolvedEntity(cacheKey, statement)
		return statement, nil
	}
	log.Printf("[RESOLVER] Direct resolution failed for %s: %v", entityID, err)
	combined := combineResolveErrors(fedErrs, err)
	if !forceRefresh && shouldNegativeCache(fedErrs, err) {
		r.rememberUnresolvable(entityID, combined)
	}
	log.Printf("[RESOLVER] All resolution methods failed for %s", entityID)
	return nil, fmt.Errorf("could not resolve entity %s through any method: %w", entityID, combined)
}

func (r *FederationResolver) ResolveTrustChain(ctx context.Context, entityID string, forceRefresh bool) (*CachedTrustChain, error) {
	log.Printf("[RESOLVER] Resolving trust chain for %s", entityID)
	cacheKey := entityID
	if !forceRefresh {
		if chain, ok := r.cachedTrustChainIfFresh(cacheKey, entityID); ok {
			return chain, nil
		}
	}
	best, lastErr := r.pickShortestValidTrustChain(ctx, entityID, forceRefresh)
	if best != nil {
		r.StoreCachedChain(best)
		log.Printf("[RESOLVER] Resolved trust chain for %s via nearest TA %s (%d statements)", entityID, best.TrustAnchor, len(best.Chain))
		return best, nil
	}
	return r.errorTrustChain(entityID, lastErr)
}

// ResolveTrustChainWithAnchor resolves a trust chain for a specific trust anchor
func (r *FederationResolver) ResolveTrustChainWithAnchor(ctx context.Context, entityID, trustAnchor string, forceRefresh bool) (*CachedTrustChain, error) {
	log.Printf("[RESOLVER] Resolving trust chain for %s with specific trust anchor %s", entityID, trustAnchor)
	cacheKey := fmt.Sprintf("%s:%s", entityID, trustAnchor)
	if !forceRefresh {
		if ch, ok := r.cachedAnchorChain(cacheKey, entityID, trustAnchor); ok {
			return ch, nil
		}
	}
	if normalizeEntityID(entityID) == normalizeEntityID(trustAnchor) {
		return r.selfTrustChain(ctx, entityID, trustAnchor)
	}
	chain, resultTrustAnchor, err := r.buildAnchorTrustChain(ctx, entityID, trustAnchor, forceRefresh)
	if err != nil {
		if isContextError(err) {
			return nil, err
		}
		return &CachedTrustChain{
			EntityID:    entityID,
			TrustAnchor: trustAnchor,
			Status:      "error",
			CachedAt:    time.Now(),
			ExpiresAt:   time.Now().Add(time.Minute),
		}, nil
	}
	return r.finalizeAnchorTrustChain(ctx, entityID, trustAnchor, chain, resultTrustAnchor)
}

// buildTrustChain recursively builds a trust chain by following authority hints
func (r *FederationResolver) buildTrustChain(ctx context.Context, entityID string, trustAnchor string, visited map[string]bool) ([]*CachedEntityStatement, error) {
	// Add debug logging here
	log.Printf("[DEBUG] Building trust chain for entity: %s, trust anchor: %s", entityID, trustAnchor)

	if visited[entityID] {
		log.Printf("[DEBUG] Entity %s already visited, preventing cycle", entityID)
		return nil, fmt.Errorf("circular reference detected: %s", entityID)
	}
	visited[entityID] = true

	// If this is the trust anchor, we've reached the top
	if entityID == trustAnchor {
		log.Printf("[DEBUG] Reached trust anchor: %s", entityID)
		// Try to resolve the trust anchor itself
		statement, err := r.ResolveEntityAny(ctx, entityID, false)
		if err != nil {
			log.Printf("[DEBUG] Failed to resolve trust anchor %s: %v", entityID, err)
			return nil, fmt.Errorf("failed to resolve trust anchor %s: %w", entityID, err)
		}
		log.Printf("[DEBUG] Successfully resolved trust anchor, returning chain with 1 entity")
		return []*CachedEntityStatement{statement}, nil
	}

	// Resolve the current entity
	log.Printf("[DEBUG] Resolving entity: %s", entityID)
	statement, err := r.ResolveEntityAny(ctx, entityID, false)
	if err != nil {
		log.Printf("[DEBUG] Failed to resolve entity %s: %v", entityID, err)
		return nil, fmt.Errorf("failed to resolve entity %s: %w", entityID, err)
	}

	// Extract authority hints - FIX: Use the correct method signature
	authorityHints, err := r.extractAuthorityHints(statement)
	if err != nil {
		log.Printf("[DEBUG] Failed to extract authority hints for %s: %v", entityID, err)
		return nil, fmt.Errorf("failed to extract authority hints: %w", err)
	}
	log.Printf("[DEBUG] Extracted authority hints for %s: %v", entityID, authorityHints)

	if len(authorityHints) == 0 {
		log.Printf("[DEBUG] No authority hints found for %s", entityID)
		return []*CachedEntityStatement{statement}, nil
	}

	// Try each authority hint
	for _, hint := range authorityHints {
		log.Printf("[DEBUG] Trying authority hint: %s", hint)
		parentChain, err := r.buildTrustChain(ctx, hint, trustAnchor, visited)
		if err != nil {
			log.Printf("[DEBUG] Authority hint %s failed: %v", hint, err)
			continue
		}

		// Build complete chain: current entity + parent chain
		completeChain := []*CachedEntityStatement{statement}
		completeChain = append(completeChain, parentChain...)

		log.Printf("[DEBUG] Built complete chain with %d entities", len(completeChain))
		return completeChain, nil
	}

	log.Printf("[DEBUG] All authority hints failed for %s", entityID)
	return nil, fmt.Errorf("no valid authority path found for %s", entityID)
}

// extractAuthorityHints extracts authority_hints from an entity statement's metadata
func (r *FederationResolver) extractAuthorityHints(entity *CachedEntityStatement) ([]string, error) {
	// Extract authority_hints from the top level of parsed claims
	authorityHintsRaw, ok := entity.ParsedClaims["authority_hints"]
	if !ok {
		return []string{}, nil // No authority hints is valid
	}

	// authority_hints should be an array of strings
	hintsArray, ok := authorityHintsRaw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("authority_hints is not an array")
	}

	var hints []string
	for _, hint := range hintsArray {
		if hintStr, ok := hint.(string); ok {
			hints = append(hints, hintStr)
		} else {
			log.Printf("[RESOLVER] Warning: non-string authority hint in %s: %v", entity.EntityID, hint)
		}
	}

	log.Printf("[RESOLVER] Extracted %d authority hints from %s", len(hints), entity.EntityID)
	return hints, nil
}

// validateJWTSignature validates a JWT signature using the issuer's public key
func (r *FederationResolver) validateJWTSignature(ctx context.Context, tokenString string, issuer string) (bool, error) {
	if !r.config.ValidateSignatures {
		log.Printf("[RESOLVER] Signature validation disabled, skipping validation for issuer %s", issuer)
		return true, nil
	}

	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		// Get the public key for this issuer via KeyProvider
		if r.KeyProvider != nil {
			pub, err := r.KeyProvider.GetPublicKey(ctx, issuer, token.Header["kid"])
			if err != nil {
				return nil, fmt.Errorf("failed to get public key for issuer %s: %w", issuer, err)
			}
			return pub, nil
		}

		// Fallback to existing behavior
		publicKey, err := r.getIssuerPublicKey(ctx, issuer, token.Header["kid"])
		if err != nil {
			return nil, fmt.Errorf("failed to get public key for issuer %s: %w", issuer, err)
		}
		return publicKey, nil
	})

	if err != nil {
		log.Printf("[RESOLVER] JWT validation failed for issuer %s: %v", issuer, err)
		return false, err
	}

	if !token.Valid {
		log.Printf("[RESOLVER] JWT signature invalid for issuer %s", issuer)
		return false, fmt.Errorf("invalid JWT signature")
	}

	log.Printf("[RESOLVER] JWT signature validated successfully for issuer %s", issuer)
	return true, nil
}

// validateJWTSignatureForEntity validates a JWT signature for an entity, with special handling for self-signed entities
func (r *FederationResolver) validateJWTSignatureForEntity(ctx context.Context, tokenString string, issuer string, currentEntity *CachedEntityStatement) (bool, error) {
	if !r.config.ValidateSignatures {
		log.Printf("[RESOLVER] Signature validation disabled, skipping validation for issuer %s", issuer)
		return true, nil
	}

	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		// Get the public key for this issuer, with special handling for self-signed entities
		if r.KeyProvider != nil {
			pub, err := r.KeyProvider.GetPublicKeyForEntity(ctx, issuer, token.Header["kid"], currentEntity)
			if err != nil {
				return nil, fmt.Errorf("failed to get public key for issuer %s: %w", issuer, err)
			}
			return pub, nil
		}

		// Fallback to existing behavior
		publicKey, err := r.getIssuerPublicKeyForEntity(ctx, issuer, token.Header["kid"], currentEntity)
		if err != nil {
			return nil, fmt.Errorf("failed to get public key for issuer %s: %w", issuer, err)
		}
		return publicKey, nil
	})

	if err != nil {
		log.Printf("[RESOLVER] JWT validation failed for issuer %s: %v", issuer, err)
		return false, err
	}

	if !token.Valid {
		log.Printf("[RESOLVER] JWT signature invalid for issuer %s", issuer)
		return false, fmt.Errorf("invalid JWT signature")
	}

	log.Printf("[RESOLVER] JWT signature validated successfully for issuer %s", issuer)
	return true, nil
}

// getIssuerPublicKey retrieves the public key for an issuer
func (r *FederationResolver) getIssuerPublicKey(ctx context.Context, issuer string, kid interface{}) (interface{}, error) {
	// First, try to get the key from the issuer's entity statement
	entity, err := r.ResolveEntityAny(ctx, issuer, false)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve issuer entity %s: %w", issuer, err)
	}

	// Look for JWK Set in the entity metadata
	jwks, err := r.extractJWKSet(entity)
	if err != nil {
		// Try to get JWKS endpoint from metadata
		jwksURL, urlErr := r.extractJWKSEndpoint(entity)
		if urlErr != nil {
			log.Printf("[RESOLVER] No JWKS found in entity metadata for %s and no JWKS endpoint, trying /.well-known/jwks.json", issuer)
			// Fall back to /.well-known/jwks.json
			jwksURL = fmt.Sprintf("%s/.well-known/jwks.json", issuer)
		} else {
			log.Printf("[RESOLVER] No JWKS found in entity metadata for %s, trying JWKS endpoint %s", issuer, jwksURL)
		}
		return r.fetchJWKSetFromURL(ctx, jwksURL, kid)
	}

	// Let KeyProvider select a key from the extracted JWKSet
	if r.KeyProvider != nil {
		return r.KeyProvider.SelectKey(jwks, kid)
	}

	// Use centralized selection helper
	return SelectKeyFromJWKSet(r, jwks, kid)
}

// getIssuerPublicKeyForEntity retrieves the public key for an issuer, with special handling for self-signed entities
func (r *FederationResolver) getIssuerPublicKeyForEntity(ctx context.Context, issuer string, kid interface{}, currentEntity *CachedEntityStatement) (interface{}, error) {
	// Special case: if the issuer is the same as the current entity (self-signed), use the entity's own JWKS
	if currentEntity != nil && issuer == currentEntity.Subject && issuer == currentEntity.Issuer {
		log.Printf("[RESOLVER] Self-signed entity %s, using its own JWKS", issuer)
		jwks, err := r.extractJWKSet(currentEntity)
		if err != nil {
			return nil, fmt.Errorf("failed to extract JWKS from self-signed entity %s: %w", issuer, err)
		}

		// Let KeyProvider select a key from the extracted JWKSet
		if r.KeyProvider != nil {
			return r.KeyProvider.SelectKey(jwks, kid)
		}

		// Fallback to local selection
		var kidStr string
		if kid != nil {
			kidStr = fmt.Sprintf("%v", kid)
		}

		for _, key := range jwks.Keys {
			if kidStr == "" || key.KeyID == kidStr {
				if rsaKey, err := r.jwkToRSAPublicKey(&key); err == nil {
					return rsaKey, nil
				}
				if ecKey, err := r.jwkToECPublicKey(&key); err == nil {
					return ecKey, nil
				}
				if edKey, err := r.jwkToEdDSAPublicKey(&key); err == nil {
					return edKey, nil
				}
			}
		}

		return nil, fmt.Errorf("no suitable public key found in self-signed entity %s", issuer)
	}

	// Normal case: resolve the issuer entity
	return r.getIssuerPublicKey(ctx, issuer, kid)
}

// ExtractFederationListEndpoint extracts federation_list_endpoint URL from entity metadata
func (r *FederationResolver) ExtractFederationListEndpoint(entity *CachedEntityStatement) (string, error) {
	metadata, ok := entity.ParsedClaims["metadata"].(map[string]interface{})
	if !ok {
		return "", fmt.Errorf("no metadata found")
	}

	federationEntity, ok := metadata["federation_entity"].(map[string]interface{})
	if !ok {
		return "", fmt.Errorf("no federation_entity metadata found")
	}

	listEndpoint, ok := federationEntity["federation_list_endpoint"].(string)
	if !ok {
		return "", fmt.Errorf("no federation_list_endpoint found in federation_entity metadata")
	}

	return listEndpoint, nil
}

func (r *FederationResolver) CheckTrustAnchor(ctx context.Context, trustAnchor string) error {
	_, _, err := r.FetchWellKnownOpenIDFederation(ctx, trustAnchor)
	if err != nil {
		return fmt.Errorf("trust anchor check failed: %w", err)
	}
	return nil
}

// tryFederationTrustChainResolve attempts to resolve a trust chain via federation endpoint
func (r *FederationResolver) tryFederationTrustChainResolve(ctx context.Context, entityID, trustAnchor string) ([]CachedEntityStatement, error) {
	// Build federation resolve URL for trust chain
	resolveURL := fmt.Sprintf("%s/resolve?sub=%s&trust_anchor=%s",
		trustAnchor,
		url.QueryEscape(entityID),
		url.QueryEscape(trustAnchor))

	// Map URL for internal Docker networking
	resolveURL = r.mapURL(resolveURL)
	if err := validateFetchURL(resolveURL, r.config != nil && r.config.AllowPrivateNetworks); err != nil {
		return nil, err
	}

	log.Printf("[RESOLVER] Trying federation trust chain resolve: %s", resolveURL)

	probeCtx, cancel := context.WithTimeout(ctx, r.federationProbeTimeout())
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, "GET", resolveURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("federation trust chain resolve request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("federation trust chain resolve failed with status %d: %s", resp.StatusCode, safeResponseSnippet(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read federation trust chain resolve response: %w", err)
	}

	trustChainJWT := string(body)
	log.Printf("[RESOLVER] Federation trust chain resolve successful, JWT length: %d", len(trustChainJWT))

	// Parse the trust chain JWT
	return r.parseTrustChainJWT(ctx, entityID, trustChainJWT, resolveURL, trustAnchor)
}

// tryTrustChainFallback attempts to build trust chain when federation response has empty trust_chain
func (r *FederationResolver) tryTrustChainFallback(ctx context.Context, topClaims map[string]interface{}, requestedEntity, trustAnchor string) ([]CachedEntityStatement, error) {
	log.Printf("[DEBUG] Trying trust chain fallback for entity %s via trust anchor %s", requestedEntity, trustAnchor)
	reqEntityNorm, _, topTA, err := trustChainFallbackClaims(topClaims, requestedEntity)
	if err != nil {
		return nil, err
	}
	stmt, resolveURL, claims, err := r.fetchTrustChainFallbackStatement(ctx, topTA, requestedEntity)
	if err != nil {
		return nil, err
	}
	return r.assembleTrustChainFallback(ctx, requestedEntity, topTA, resolveURL, stmt, claims, reqEntityNorm)
}

// QueryFederationListEndpoint queries a federation list endpoint with optional parameters
// Implements retry logic with exponential backoff for robust handling of network failures
func (r *FederationResolver) QueryFederationListEndpoint(ctx context.Context, listEndpoint string, entityType, trustMarked, trustMarkType, intermediate string) ([]string, error) {
	reqURL := r.mapURL(buildFederationListURL(listEndpoint, entityType, trustMarked, trustMarkType, intermediate))
	if err := validateFetchURL(reqURL, r.config != nil && r.config.AllowPrivateNetworks); err != nil {
		return nil, err
	}
	log.Printf("[RESOLVER] Querying federation list endpoint: %s", reqURL)

	maxRetries := r.config.MaxRetries
	if maxRetries == 0 {
		maxRetries = 3
	}

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			if err := r.waitFederationListBackoff(ctx, attempt, maxRetries); err != nil {
				return nil, err
			}
		}
		entityIDs, err, retry := r.federationListAttempt(ctx, reqURL)
		if err == nil {
			log.Printf("[RESOLVER] Retrieved %d entities from federation list endpoint (attempt %d)", len(entityIDs), attempt+1)
			return entityIDs, nil
		}
		lastErr = err
		if !retry || attempt == maxRetries {
			break
		}
	}
	return nil, fmt.Errorf("federation list query failed after %d attempts: %w", maxRetries+1, lastErr)
}

// parseFederationListJWT parses a federation list JWT response
func (r *FederationResolver) parseFederationListJWT(jwtStr string) ([]string, error) {
	log.Printf("[RESOLVER] Parsing federation list JWT (length: %d)", len(jwtStr))

	// Parse JWT without verification to extract claims
	token, _, err := jwt.NewParser().ParseUnverified(jwtStr, jwt.MapClaims{})
	if err != nil {
		log.Printf("[RESOLVER] JWT parsing error: %v", err)
		return nil, fmt.Errorf("failed to parse federation list JWT: %w", err)
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		log.Printf("[RESOLVER] Invalid JWT claims type: %T", token.Claims)
		return nil, fmt.Errorf("invalid JWT claims in federation list response")
	}

	log.Printf("[RESOLVER] JWT claims keys: %v", getMapKeys(claims))

	// Extract federation_list array
	federationListRaw, ok := claims["federation_list"]
	if !ok {
		log.Printf("[RESOLVER] federation_list claim not found in JWT claims")
		return nil, fmt.Errorf("federation_list claim not found in JWT")
	}

	log.Printf("[RESOLVER] federation_list raw value type: %T", federationListRaw)

	// federation_list should be an array of strings
	listArray, ok := federationListRaw.([]interface{})
	if !ok {
		log.Printf("[RESOLVER] federation_list is not an array, got type: %T", federationListRaw)
		return nil, fmt.Errorf("federation_list is not an array")
	}

	log.Printf("[RESOLVER] federation_list array length: %d", len(listArray))

	var entityIDs []string
	for i, item := range listArray {
		if id, ok := item.(string); ok {
			entityIDs = append(entityIDs, id)
		} else {
			log.Printf("[RESOLVER] Warning: non-string entity ID at index %d: %v (type: %T)", i, item, item)
		}
	}

	log.Printf("[RESOLVER] Successfully parsed %d entity IDs from federation list JWT", len(entityIDs))
	return entityIDs, nil
}

// isRetryableError determines if an error should trigger a retry
func (r *FederationResolver) isRetryableError(err error) bool {
	return errorLooksRetryable(err)
}
