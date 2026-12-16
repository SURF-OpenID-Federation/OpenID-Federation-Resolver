package resolver

import (
	"context"
	"fmt"
	"log"
	"time"
)

func (r *FederationResolver) cachedTrustChainIfFresh(cacheKey, entityID string) (*CachedTrustChain, bool) {
	cached, found := r.chainCache.Get(cacheKey)
	if !found {
		return nil, false
	}
	chain := cached.(*CachedTrustChain)
	if time.Now().After(chain.ExpiresAt) {
		log.Printf("[RESOLVER] Cached trust chain for %s expired at %v, removing from cache", entityID, chain.ExpiresAt)
		r.chainCache.Remove(cacheKey)
		return nil, false
	}
	for _, ent := range chain.Chain {
		if time.Now().After(ent.ExpiresAt) {
			log.Printf("[RESOLVER] Cached trust chain for %s contains expired entity %s, removing cached chain", entityID, ent.EntityID)
			r.chainCache.Remove(cacheKey)
			return nil, false
		}
	}
	log.Printf("[RESOLVER] Cache hit for trust chain %s", entityID)
	return chain, true
}

func (r *FederationResolver) pickShortestValidTrustChain(ctx context.Context, entityID string, forceRefresh bool) (*CachedTrustChain, error) {
	var best *CachedTrustChain
	var lastErr error
	for _, trustAnchor := range r.config.TrustAnchors {
		log.Printf("[RESOLVER] Trying to build trust chain via trust anchor: %s", trustAnchor)
		chain, err := r.ResolveTrustChainWithAnchor(ctx, entityID, trustAnchor, forceRefresh)
		if err != nil {
			log.Printf("[RESOLVER] Trust chain via %s failed: %v", trustAnchor, err)
			lastErr = err
			continue
		}
		if chain == nil || chain.Status != "valid" || len(chain.Chain) == 0 {
			if chain != nil {
				lastErr = fmt.Errorf("trust chain via %s: %s", trustAnchor, chain.Status)
			}
			continue
		}
		if best == nil || len(chain.Chain) < len(best.Chain) {
			best = chain
		}
	}
	if best != nil {
		return best, nil
	}
	return nil, lastErr
}

func (r *FederationResolver) errorTrustChain(entityID string, lastErr error) (*CachedTrustChain, error) {
	log.Printf("[RESOLVER] Failed to build trust chain for %s via any trust anchor", entityID)
	errorChain := &CachedTrustChain{
		EntityID:    entityID,
		TrustAnchor: "",
		Status:      "error",
		CachedAt:    time.Now(),
		ExpiresAt:   time.Now().Add(time.Minute),
		Chain:       []CachedEntityStatement{},
	}
	r.StoreCachedChain(errorChain)
	if lastErr != nil {
		return errorChain, fmt.Errorf("failed to build trust chain: %w", lastErr)
	}
	return errorChain, fmt.Errorf("failed to build trust chain for %s", entityID)
}

func (r *FederationResolver) cachedAnchorChain(cacheKey, entityID, trustAnchor string) (*CachedTrustChain, bool) {
	cached, found := r.chainCache.Get(cacheKey)
	if !found {
		return nil, false
	}
	ch := cached.(*CachedTrustChain)
	if ch.Status == "error" && len(ch.Chain) == 0 {
		r.chainCache.Remove(cacheKey)
		return nil, false
	}
	log.Printf("[RESOLVER] Cache hit for trust chain %s with anchor %s", entityID, trustAnchor)
	return ch, true
}

func (r *FederationResolver) selfTrustChain(ctx context.Context, entityID, trustAnchor string) (*CachedTrustChain, error) {
	ec, err := r.tryDirectResolve(ctx, entityID)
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
	out := &CachedTrustChain{
		EntityID:    entityID,
		TrustAnchor: trustAnchor,
		Status:      "valid",
		Chain:       []CachedEntityStatement{*ec},
		CachedAt:    time.Now(),
		ExpiresAt:   time.Now().Add(24 * time.Hour),
	}
	if err := r.validateTrustChain(ctx, out.Chain); err != nil {
		if isContextError(err) {
			return nil, err
		}
		out.Status = "invalid"
	}
	r.StoreCachedChain(out)
	return out, nil
}

func (r *FederationResolver) buildAnchorTrustChain(ctx context.Context, entityID, trustAnchor string, forceRefresh bool) ([]CachedEntityStatement, string, error) {
	chain, err := r.tryFederationTrustChainResolve(ctx, entityID, trustAnchor)
	if err == nil {
		log.Printf("[RESOLVER] Federation trust chain resolve succeeded for %s via %s (%d entries)", entityID, trustAnchor, len(chain))
		return chain, trustAnchor, nil
	}
	if isContextError(err) || ctx.Err() != nil {
		return nil, "", err
	}
	log.Printf("[RESOLVER] Federation trust chain resolve failed for %s via %s: %v; falling back to authority_hints walk", entityID, trustAnchor, err)
	chain, resultTrustAnchor, err := r.buildTrustChainWithAnchor(ctx, entityID, trustAnchor, forceRefresh, make(map[string]bool))
	if err != nil {
		log.Printf("[RESOLVER] Failed to build trust chain for %s with anchor %s: %v", entityID, trustAnchor, err)
		return nil, "", err
	}
	return chain, resultTrustAnchor, nil
}

func (r *FederationResolver) finalizeAnchorTrustChain(ctx context.Context, entityID, trustAnchor string, chain []CachedEntityStatement, resultTrustAnchor string) (*CachedTrustChain, error) {
	if normalizeEntityID(resultTrustAnchor) != normalizeEntityID(trustAnchor) {
		log.Printf("[RESOLVER] Trust anchor mismatch: requested %s, got %s", trustAnchor, resultTrustAnchor)
		errorChain := &CachedTrustChain{
			EntityID:    entityID,
			TrustAnchor: trustAnchor,
			Status:      "invalid",
			CachedAt:    time.Now(),
			ExpiresAt:   time.Now().Add(time.Minute),
			Chain:       []CachedEntityStatement{},
		}
		r.StoreCachedChain(errorChain)
		return errorChain, nil
	}
	if completed, cerr := r.completeChainToTrustAnchor(ctx, chain, entityID, trustAnchor); cerr == nil {
		chain = completed
	} else {
		log.Printf("[RESOLVER] Trust chain for %s via %s is incomplete: %v", entityID, trustAnchor, cerr)
		if isContextError(cerr) {
			return nil, cerr
		}
		return &CachedTrustChain{
			EntityID:    entityID,
			TrustAnchor: trustAnchor,
			Status:      "invalid",
			CachedAt:    time.Now(),
			ExpiresAt:   time.Now().Add(time.Minute),
			Chain:       chain,
		}, nil
	}
	cachedChain := &CachedTrustChain{
		EntityID:    entityID,
		TrustAnchor: trustAnchor,
		Status:      "valid",
		CachedAt:    time.Now(),
		Chain:       chain,
	}
	if err := r.validateTrustChain(ctx, chain); err != nil {
		log.Printf("[RESOLVER] Trust chain validation failed for %s with anchor %s: %v", entityID, trustAnchor, err)
		if isContextError(err) {
			return nil, err
		}
		cachedChain.Status = "invalid"
	} else {
		log.Printf("[RESOLVER] Trust chain validation successful for %s with anchor %s", entityID, trustAnchor)
	}
	r.StoreCachedChain(cachedChain)
	log.Printf("[RESOLVER] Successfully built trust chain for %s with anchor %s (%d entities)", entityID, trustAnchor, len(chain))
	return cachedChain, nil
}
