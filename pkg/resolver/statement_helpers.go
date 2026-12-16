package resolver

import (
	"context"
	"log"
	"time"
)

func applyStatementTimes(cached *CachedEntityStatement, claims map[string]interface{}) {
	if iat, ok := claims["iat"].(float64); ok {
		cached.IssuedAt = time.Unix(int64(iat), 0)
	}
	if exp, ok := claims["exp"].(float64); ok {
		cached.ExpiresAt = time.Unix(int64(exp), 0)
	}
}

func (r *FederationResolver) maybeValidateSelfSigned(ctx context.Context, cached *CachedEntityStatement, entityID string) {
	if cached.Issuer == cached.Subject {
		if err := r.validateEntitySignature(ctx, cached); err != nil {
			log.Printf("[RESOLVER] Self-signed entity signature validation failed for %s: %v", entityID, err)
		} else {
			log.Printf("[RESOLVER] Self-signed entity signature validated successfully for %s", entityID)
		}
		return
	}
	log.Printf("[RESOLVER] Skipping signature validation for subordinate entity %s (issuer: %s)", entityID, cached.Issuer)
}

func cachedFromStatementClaims(entityID, statement, fetchedFrom, trustAnchor string, claims map[string]interface{}) *CachedEntityStatement {
	sub := claimString(claims, "sub")
	cached := &CachedEntityStatement{
		EntityID:     statementEntityID(sub, entityID),
		Statement:    statement,
		ParsedClaims: claims,
		Issuer:       claimString(claims, "iss"),
		Subject:      sub,
		TrustAnchor:  trustAnchor,
		CachedAt:     time.Now(),
		ExpiresAt:    time.Now().Add(time.Hour),
		FetchedFrom:  fetchedFrom,
		Validated:    false,
	}
	applyStatementTimes(cached, claims)
	return cached
}
