package resolver

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"log"
	"math/big"

	"github.com/harrykodden/keymanager"
)

func (r *FederationResolver) resolverJWKSFromKeyManager(ctx context.Context) ([]map[string]interface{}, bool) {
	if r.KeyManager == nil {
		return nil, false
	}
	jwksMap, err := r.KeyManager.GetJWKS(ctx)
	if err != nil {
		return nil, false
	}
	keysArr, ok := jwksMap["keys"].([]interface{})
	if !ok {
		return nil, false
	}
	out := []map[string]interface{}{}
	for _, ki := range keysArr {
		m, ok := ki.(map[string]interface{})
		if !ok {
			continue
		}
		kid, _ := m["kid"].(string)
		if kid != "" {
			if st, err := r.KeyManager.KeyStatus(ctx, kid); err == nil && st == keymanager.KeyStatusRetired {
				continue
			}
		}
		out = append(out, m)
	}
	return out, true
}

func (r *FederationResolver) resolverJWKSFromSigningKey() []map[string]interface{} {
	if r.signingKey == nil {
		return []map[string]interface{}{}
	}
	rsaPrivateKey, ok := r.signingKey.(*rsa.PrivateKey)
	if !ok {
		log.Printf("[RESOLVER] Signing key is not RSA, JWKS generation may fail")
		return []map[string]interface{}{}
	}
	publicKey := &rsaPrivateKey.PublicKey
	nBytes := publicKey.N.Bytes()
	eBytes := big.NewInt(int64(publicKey.E)).Bytes()
	jwk := map[string]interface{}{
		"kty": "RSA",
		"use": "sig",
		"kid": r.getResolverSigningKeyID(),
		"alg": "RS256",
		"n":   base64.RawURLEncoding.EncodeToString(nBytes),
		"e":   base64.RawURLEncoding.EncodeToString(eBytes),
	}
	return []map[string]interface{}{jwk}
}
