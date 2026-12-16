package resolver

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"log"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func signingAlgForKey(signingKey interface{}) (jwt.SigningMethod, string) {
	switch signingKey.(type) {
	case *rsa.PrivateKey:
		return jwt.SigningMethodRS256, "RS256"
	default:
		return jwt.SigningMethodES256, "ES256"
	}
}

func (r *FederationResolver) signClaimsWithKeyManager(ctx context.Context, kid, typ string, claims jwt.MapClaims, signingKey interface{}) (string, bool) {
	if r.KeyManager == nil || kid == "" {
		return "", false
	}
	hdr := map[string]interface{}{"typ": typ, "kid": kid}
	if signingKey != nil {
		_, alg := signingAlgForKey(signingKey)
		hdr["alg"] = alg
	} else if r.signingKey != nil {
		_, alg := signingAlgForKey(r.signingKey)
		hdr["alg"] = alg
	} else {
		hdr["alg"] = "ES256"
	}
	hb, _ := json.Marshal(hdr)
	pb, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sig, err := r.KeyManager.Sign(ctx, kid, []byte(signingInput))
	if err != nil {
		log.Printf("[RESOLVER] warning: KeyManager.Sign failed: %v, falling back to local key", err)
		return "", false
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), true
}

func signClaimsLocally(signingKey interface{}, kid, typ string, claims jwt.MapClaims) (string, error) {
	method, _ := signingAlgForKey(signingKey)
	token := jwt.NewWithClaims(method, claims)
	token.Header["typ"] = typ
	token.Header["kid"] = kid
	return token.SignedString(signingKey)
}

func minClaimsChainExpiry(chain []CachedEntityStatement, fallback int64) int64 {
	minExp := fallback
	for _, ce := range chain {
		if ce.ParsedClaims == nil {
			continue
		}
		if expVal, ok := ce.ParsedClaims["exp"].(float64); ok {
			if int64(expVal) < minExp {
				minExp = int64(expVal)
			}
		}
	}
	return minExp
}

func (r *FederationResolver) resolveResponseClaims(trustChain *CachedTrustChain, trustAnchor string, resolvedMeta map[string]interface{}) jwt.MapClaims {
	now := time.Now()
	minExp := minClaimsChainExpiry(trustChain.Chain, now.Unix()+86400)
	resolverEntityID := r.config.ResolverEntityID
	if resolverEntityID == "" {
		resolverEntityID = trustAnchor
	}
	return jwt.MapClaims{
		"iss":         resolverEntityID,
		"sub":         trustChain.EntityID,
		"iat":         now.Unix(),
		"exp":         minExp,
		"metadata":    resolvedMeta,
		"trust_chain": canonicalTrustChainJWTs(trustChain.Chain, trustChain.EntityID, trustAnchor),
	}
}

func applySnapshotClaims(claims jwt.MapClaims, snap *Config) {
	if snap == nil {
		return
	}
	if len(snap.AuthorityHints) > 0 {
		claims["authority_hints"] = snap.AuthorityHints
	}
	if len(snap.Crit) > 0 {
		claims["crit"] = snap.Crit
	}
	if len(snap.TrustMarks) > 0 {
		claims["trust_marks"] = snap.TrustMarks
	}
}

func (r *FederationResolver) signingKeyForKid(ctx context.Context, kid string) interface{} {
	if r.KeyManager != nil && kid != "" {
		if sk, err := r.KeyManager.GetSigningKey(ctx, kid); err == nil {
			return sk
		}
	}
	return r.signingKey
}
