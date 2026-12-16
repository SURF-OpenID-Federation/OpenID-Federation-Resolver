package resolver

import (
	"context"

	"crypto"

	"fmt"
	"log"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/harrykodden/keymanager"
)

// RegisterTrustAnchor registers a trust anchor with the resolver
func (r *FederationResolver) RegisterTrustAnchor(registration *TrustAnchorRegistration) error {
	if registration == nil || registration.EntityID == "" {
		return fmt.Errorf("registration entity_id is required")
	}
	r.registeredMu.Lock()
	defer r.registeredMu.Unlock()
	if r.registeredAnchors == nil {
		r.registeredAnchors = make(map[string]*TrustAnchorRegistration)
	}

	registration.RegisteredAt = time.Now()
	r.registeredAnchors[registration.EntityID] = registration
	r.persistAfterChange()

	log.Printf("[RESOLVER] Registered trust anchor: %s", registration.EntityID)
	return nil
}

// UnregisterTrustAnchor removes a trust anchor registration
func (r *FederationResolver) UnregisterTrustAnchor(entityID string) error {
	r.registeredMu.Lock()
	defer r.registeredMu.Unlock()
	if r.registeredAnchors == nil {
		return fmt.Errorf("trust anchor %s not found", entityID)
	}

	if _, exists := r.registeredAnchors[entityID]; !exists {
		return fmt.Errorf("trust anchor %s not found", entityID)
	}

	delete(r.registeredAnchors, entityID)
	r.persistAfterChange()
	log.Printf("[RESOLVER] Unregistered trust anchor: %s", entityID)
	return nil
}

// ListRegisteredTrustAnchors returns a copy of registered trust anchors
func (r *FederationResolver) ListRegisteredTrustAnchors() map[string]*TrustAnchorRegistration {
	r.registeredMu.RLock()
	defer r.registeredMu.RUnlock()
	if r.registeredAnchors == nil {
		return make(map[string]*TrustAnchorRegistration)
	}
	out := make(map[string]*TrustAnchorRegistration, len(r.registeredAnchors))
	for k, v := range r.registeredAnchors {
		out[k] = v
	}
	return out
}

// IsAuthorizedForTrustAnchor checks if resolver can sign for a trust anchor
func (r *FederationResolver) IsAuthorizedForTrustAnchor(trustAnchor string) bool {
	r.registeredMu.RLock()
	defer r.registeredMu.RUnlock()
	if r.registeredAnchors == nil {
		return false
	}

	registration, exists := r.registeredAnchors[trustAnchor]
	if !exists || registration == nil {
		return false
	}

	return time.Now().Before(registration.ExpiresAt)
}

// CreateSignedTrustChainResponse creates a signed JWT response for a trust chain
func (r *FederationResolver) CreateSignedTrustChainResponse(trustChain *CachedTrustChain, trustAnchor string) (string, error) {
	return r.CreateSignedTrustChainResponseWithContext(context.Background(), trustChain, trustAnchor)
}

func (r *FederationResolver) CreateSignedTrustChainResponseWithContext(ctx context.Context, trustChain *CachedTrustChain, trustAnchor string) (string, error) {
	if !r.IsAuthorizedForTrustAnchor(trustAnchor) {
		return "", fmt.Errorf("not authorized to sign for trust anchor %s", trustAnchor)
	}
	if trustChain != nil {
		trustChain.Chain = DeduplicateCachedChain(trustChain.Chain)
	}
	resolvedMeta, err := applyMetadataPolicy(trustChain.Chain)
	if err != nil {
		return "", fmt.Errorf("metadata policy: %w", err)
	}
	if resolvedMeta == nil {
		resolvedMeta = make(map[string]interface{})
	}
	claims := r.resolveResponseClaims(trustChain, trustAnchor, resolvedMeta)
	kid := r.getResolverSigningKeyID()
	if signed, ok := r.signClaimsWithKeyManager(ctx, kid, "resolve-response+jwt", claims, r.signingKey); ok {
		return signed, nil
	}
	signingKey, err := r.getSigningKeyForTrustAnchor(ctx, trustAnchor)
	if err != nil {
		return "", fmt.Errorf("failed to get signing key: %w", err)
	}
	tokenString, err := signClaimsLocally(signingKey, kid, "resolve-response+jwt", claims)
	if err != nil {
		return "", fmt.Errorf("failed to sign token: %w", err)
	}
	return tokenString, nil
}

// ResolveAndSign resolves a trust chain and returns a signed response
func (r *FederationResolver) ResolveAndSign(ctx context.Context, entityID, trustAnchor string) (string, error) {
	// First resolve the trust chain
	trustChain, err := r.ResolveTrustChainWithAnchor(ctx, entityID, trustAnchor, false)
	if err != nil {
		return "", fmt.Errorf("failed to resolve trust chain: %w", err)
	}

	// Then create signed response (propagate ctx)
	return r.CreateSignedTrustChainResponseWithContext(ctx, trustChain, trustAnchor)
}

// Helper functions

func (r *FederationResolver) getResolverSigningKeyID() string {
	r.keysMu.RLock()
	defer r.keysMu.RUnlock()
	return r.signingkid
}

// padBase64 and extractMetadataStatement moved to utils.go

func (r *FederationResolver) getSigningKeyForTrustAnchor(ctx context.Context, trustAnchor string) (crypto.PrivateKey, error) {
	r.registeredMu.RLock()
	_, exists := r.registeredAnchors[trustAnchor]
	r.registeredMu.RUnlock()
	if !exists {
		return nil, fmt.Errorf("trust anchor not registered")
	}

	kid := r.getResolverSigningKeyID()
	// Prefer KeyManager-provided signing key if available
	if r.KeyManager != nil && kid != "" {
		if sk, err := r.KeyManager.GetSigningKey(ctx, kid); err == nil {
			if priv, ok := sk.(crypto.PrivateKey); ok {
				return priv, nil
			}
			// fallback: return whatever was stored in resolver
		}
	}
	if sk, ok := r.signingKey.(crypto.PrivateKey); ok {
		return sk, nil
	}
	return nil, fmt.Errorf("no signing key available")
}

func convertChainToJWTArray(chain []CachedEntityStatement) []string {
	result := make([]string, len(chain))
	for i, stmt := range chain {
		result[i] = stmt.Statement
	}
	return result
}

// InitializeResolverKeys initializes the resolver's own signing keys
func (r *FederationResolver) InitializeResolverKeys() error {
	return r.InitializeResolverKeysWithContext(context.Background())
}

// InitializeResolverKeysWithContext initializes the resolver's signing keys using the provided context
func (r *FederationResolver) InitializeResolverKeysWithContext(ctx context.Context) error {
	if r.KeyManager == nil {
		if km, err := keymanager.NewDefaultKeyManager(); err == nil {
			r.KeyManager = km
			log.Printf("[RESOLVER] using KeyManager backend for resolver keys")
		} else {
			log.Printf("[RESOLVER] warning: failed to create default KeyManager: %v", err)
		}
	}
	if r.KeyManager != nil {
		return r.initializeKeysViaKeyManager(ctx)
	}
	return r.initializeKeysFallbackRSA()
}

// ValidateSignedResponse validates a signed response from another resolver
func (r *FederationResolver) ValidateSignedResponse(signedResponse string) (*ResolverSignedResponse, error) {
	// Parse the JWT
	token, err := jwt.Parse(signedResponse, func(token *jwt.Token) (interface{}, error) {
		// Verify signing method
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}

		// Get the issuer (resolver) public key
		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			return nil, fmt.Errorf("invalid claims")
		}

		issuer, ok := claims["iss"].(string)
		if !ok {
			return nil, fmt.Errorf("missing issuer")
		}

		// Retrieve resolver's public key (implementation dependent)
		return r.getResolverPublicKey(issuer)
	})

	if err != nil {
		return nil, fmt.Errorf("JWT validation failed: %w", err)
	}

	if !token.Valid {
		return nil, fmt.Errorf("invalid JWT")
	}

	// Extract claims and construct response
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("invalid JWT claims")
	}

	response := &ResolverSignedResponse{
		EntityID:    getString(claims, "sub"),
		TrustAnchor: getString(claims, "trust_anchor"),
		Issuer:      getString(claims, "iss"),
		IssuedAt:    time.Unix(int64(getFloat64(claims, "iat")), 0),
		ExpiresAt:   time.Unix(int64(getFloat64(claims, "exp")), 0),
	}

	// Extract metadata
	if metadata, ok := claims["metadata"].(map[string]interface{}); ok {
		response.Metadata = metadata
	}

	return response, nil
}

// Helper functions for JWT claim extraction
func getString(claims jwt.MapClaims, key string) string {
	if val, ok := claims[key].(string); ok {
		return val
	}
	return ""
}

func getFloat64(claims jwt.MapClaims, key string) float64 {
	if val, ok := claims[key].(float64); ok {
		return val
	}
	return 0
}

func (r *FederationResolver) getResolverPublicKey(issuer string) (interface{}, error) {
	// Implementation would fetch the resolver's public key
	// This is a placeholder
	return nil, fmt.Errorf("resolver public key retrieval not implemented")
}

// GetResolverEntityStatement creates and returns the resolver's own entity statement
// This is required per OpenID Federation spec so clients can verify resolver signatures
func (r *FederationResolver) GetResolverEntityStatement() (string, error) {
	return r.GetResolverEntityStatementWithContext(context.Background())
}

// Context-aware variant that accepts a context for KeyManager calls.
func (r *FederationResolver) GetResolverEntityStatementWithContext(ctx context.Context) (string, error) {
	if r.config.ResolverEntityID == "" {
		return "", fmt.Errorf("resolver entity ID not configured")
	}
	now := time.Now()
	lifetime := 24 * time.Hour
	snap := r.SnapshotConfig()
	if snap != nil && snap.EntityStatementLifetime > 0 {
		lifetime = snap.EntityStatementLifetime
	}
	entityID := strings.TrimRight(r.config.ResolverEntityID, "/")
	claims := jwt.MapClaims{
		"iss": entityID,
		"sub": entityID,
		"iat": now.Unix(),
		"exp": now.Add(lifetime).Unix(),
		"jwks": map[string]interface{}{
			"keys": r.getResolverJWKSWithContext(ctx),
		},
		"metadata": r.publishedMetadata(entityID),
	}
	applySnapshotClaims(claims, snap)
	kid := r.getResolverSigningKeyID()
	signingKey := r.signingKeyForKid(ctx, kid)
	if signed, ok := r.signClaimsWithKeyManager(ctx, kid, "entity-statement+jwt", claims, signingKey); ok {
		return signed, nil
	}
	tokenString, err := signClaimsLocally(signingKey, kid, "entity-statement+jwt", claims)
	if err != nil {
		return "", fmt.Errorf("failed to sign entity statement: %w", err)
	}
	return tokenString, nil
}

// federationEntityMetadata is OpenID Federation §5.1.1 metadata for this resolver.
// federation_resolve_endpoint is the spec parameter for the resolve service.
// federation_collection_endpoint is an additional property (entity-collection draft).
// federation_list_endpoint is omitted: that parameter is for listing this entity's
// immediate subordinates, not proxying another trust anchor's list.
func (r *FederationResolver) federationEntityMetadata(entityID string) map[string]interface{} {
	md := map[string]interface{}{
		"federation_resolve_endpoint":    federationEndpointURL(entityID, "/api/v1/resolve"),
		"federation_collection_endpoint": federationEndpointURL(entityID, "/api/v1/collection"),
	}
	name := "Federation Resolver"
	if r.config != nil {
		r.configMu.RLock()
		cfg := r.config
		if n := strings.TrimSpace(cfg.OrganizationName); n != "" {
			name = n
		}
		if u := strings.TrimSpace(cfg.OrganizationURI); u != "" {
			md["organization_uri"] = u
		}
		if u := strings.TrimSpace(cfg.LogoURI); u != "" {
			md["logo_uri"] = u
		}
		if len(cfg.Contacts) > 0 {
			contacts := make([]string, 0, len(cfg.Contacts))
			for _, c := range cfg.Contacts {
				c = strings.TrimSpace(c)
				if c != "" {
					contacts = append(contacts, c)
				}
			}
			if len(contacts) > 0 {
				md["contacts"] = contacts
			}
		}
		r.configMu.RUnlock()
	}
	md["organization_name"] = name
	return md
}

// publishedMetadata is Entity Configuration metadata: protocol types plus any operator overlay.
func (r *FederationResolver) publishedMetadata(entityID string) map[string]interface{} {
	fed := r.federationEntityMetadata(entityID)
	res := r.federationResolverMetadata(entityID)
	meta := map[string]interface{}{
		"federation_entity":   fed,
		"federation_resolver": res,
	}
	snap := r.SnapshotConfig()
	if snap == nil || snap.MetadataOverlay == nil {
		return meta
	}
	for typ, obj := range snap.MetadataOverlay {
		if obj == nil {
			continue
		}
		existing, _ := meta[typ].(map[string]interface{})
		if existing == nil {
			existing = map[string]interface{}{}
		}
		for k, v := range obj {
			existing[k] = v
		}
		if typ == "federation_entity" || typ == "federation_resolver" {
			existing["federation_resolve_endpoint"] = federationEndpointURL(entityID, "/api/v1/resolve")
			existing["federation_collection_endpoint"] = federationEndpointURL(entityID, "/api/v1/collection")
			delete(existing, "federation_fetch_endpoint")
			delete(existing, "federation_list_endpoint")
		}
		meta[typ] = existing
	}
	return meta
}

// federationResolverMetadata is the explicit Entity Type Identifier for this
// service. OpenID Federation does not define federation_resolver in the core
// spec; it is published so operators can distinguish a resolver from a Trust
// Anchor that also has federation_resolve_endpoint on federation_entity.
func (r *FederationResolver) federationResolverMetadata(entityID string) map[string]interface{} {
	return map[string]interface{}{
		"federation_resolve_endpoint":    federationEndpointURL(entityID, "/api/v1/resolve"),
		"federation_collection_endpoint": federationEndpointURL(entityID, "/api/v1/collection"),
	}
}

func federationEndpointURL(entityID, relPath string) string {
	base := strings.TrimRight(strings.TrimSpace(entityID), "/")
	if !strings.HasPrefix(relPath, "/") {
		relPath = "/" + relPath
	}
	return base + relPath
}

// getResolverJWKS returns the resolver's public keys in JWKS format
func (r *FederationResolver) getResolverJWKS() []map[string]interface{} {
	return r.getResolverJWKSWithContext(context.Background())
}

// Context-aware variant of getResolverJWKS
func (r *FederationResolver) getResolverJWKSWithContext(ctx context.Context) []map[string]interface{} {
	if out, ok := r.resolverJWKSFromKeyManager(ctx); ok {
		return out
	}
	return r.resolverJWKSFromSigningKey()
}
