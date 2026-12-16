package resolver

import (
	"context"
	"fmt"
	"log"
	"time"
)

func (r *FederationResolver) cachedEntityIfFresh(cacheKey, entityID, trustAnchor string) (*CachedEntityStatement, bool) {
	cached, found := r.entityCache.Get(cacheKey)
	if !found {
		return nil, false
	}
	statement := cached.(*CachedEntityStatement)
	if time.Now().After(statement.ExpiresAt) {
		log.Printf("[RESOLVER] Cached entity %s via %s expired at %v, removing from cache", entityID, trustAnchor, statement.ExpiresAt)
		r.entityCache.Remove(cacheKey)
		r.forgetCachedEntity(cacheKey)
		return nil, false
	}
	log.Printf("[RESOLVER] Cache hit for entity %s via %s", entityID, trustAnchor)
	r.rememberCachedEntity(cacheKey, statement)
	return statement, true
}

func (r *FederationResolver) entityIsConfiguredTrustAnchor(entityID string) bool {
	for _, ta := range r.config.TrustAnchors {
		if entityID == ta {
			return true
		}
	}
	return false
}

func (r *FederationResolver) cacheResolvedEntity(cacheKey string, statement *CachedEntityStatement) {
	r.entityCache.Set(cacheKey, statement, time.Until(statement.ExpiresAt))
	r.rememberCachedEntity(cacheKey, statement)
}

func (r *FederationResolver) resolveTrustAnchorEntity(ctx context.Context, entityID, trustAnchor, cacheKey string, forceRefresh bool) (*CachedEntityStatement, error) {
	log.Printf("[RESOLVER] Skipping federation resolve for entity %s (is trust anchor), using direct resolve", entityID)
	statement, err := r.tryDirectResolve(ctx, entityID)
	if err != nil {
		if !forceRefresh && isPermanentDirectFailure(err) {
			r.rememberUnresolvable(entityID, err)
		}
		return nil, fmt.Errorf("direct resolve failed for trust anchor %s: %w", entityID, err)
	}
	r.cacheResolvedEntity(cacheKey, statement)
	return statement, nil
}

func (r *FederationResolver) resolveViaFederationOrDirect(ctx context.Context, entityID, trustAnchor, cacheKey string, forceRefresh bool) (*CachedEntityStatement, error) {
	var fedErr error
	statement, err := r.tryFederationResolve(ctx, entityID, trustAnchor)
	if err == nil {
		r.cacheResolvedEntity(cacheKey, statement)
		return statement, nil
	}
	fedErr = err
	if isNotFederationMember(err) {
		log.Printf("[RESOLVER] Federation resolve: %s is not a member via %s", entityID, trustAnchor)
	} else {
		log.Printf("[RESOLVER] Federation resolve failed for %s via %s: %v", entityID, trustAnchor, err)
	}

	statement, err = r.tryDirectResolve(ctx, entityID)
	if err == nil {
		r.cacheResolvedEntity(cacheKey, statement)
		return statement, nil
	}
	log.Printf("[RESOLVER] Direct resolve failed for %s: %v", entityID, err)
	if !forceRefresh && shouldNegativeCache([]error{fedErr}, err) {
		r.rememberUnresolvable(entityID, combineResolveErrors([]error{fedErr}, err))
	}
	return nil, fmt.Errorf("failed to resolve entity %s via any method", entityID)
}
