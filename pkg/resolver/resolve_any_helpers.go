package resolver

import (
	"context"
	"log"
)

func (r *FederationResolver) resolveConfiguredTADirect(ctx context.Context, entityID, cacheKey string) (*CachedEntityStatement, error) {
	statement, err := r.tryDirectResolve(ctx, entityID)
	if err != nil {
		return nil, err
	}
	r.cacheResolvedEntity(cacheKey, statement)
	return statement, nil
}

func (r *FederationResolver) resolveViaAnyTrustAnchor(ctx context.Context, entityID, cacheKey string) (*CachedEntityStatement, []error, error) {
	fedErrs := make([]error, 0, len(r.config.TrustAnchors))
	for _, ta := range r.config.TrustAnchors {
		if err := ctx.Err(); err != nil {
			return nil, fedErrs, err
		}
		statement, err := r.tryFederationResolve(ctx, entityID, ta)
		if err == nil {
			log.Printf("[RESOLVER] Successfully resolved %s via trust anchor %s", entityID, ta)
			r.cacheResolvedEntity(cacheKey, statement)
			return statement, fedErrs, nil
		}
		if ctx.Err() != nil {
			return nil, fedErrs, ctx.Err()
		}
		fedErrs = append(fedErrs, err)
		if isNotFederationMember(err) {
			log.Printf("[RESOLVER] %s not a member of %s", entityID, ta)
		} else {
			log.Printf("[RESOLVER] Federation resolve failed for %s via %s: %v", entityID, ta, err)
		}
	}
	return nil, fedErrs, nil
}
