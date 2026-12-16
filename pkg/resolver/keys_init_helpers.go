package resolver

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"log"
	"math/big"
	"time"

	"github.com/harrykodden/keymanager"
)

func jwkFromKeyManagerMap(m map[string]interface{}) JWK {
	j := JWK{}
	if v, ok := m["kty"].(string); ok {
		j.KeyType = v
	}
	if v, ok := m["kid"].(string); ok {
		j.KeyID = v
	}
	if v, ok := m["alg"].(string); ok {
		j.Algorithm = v
	}
	if v, ok := m["n"].(string); ok {
		j.Modulus = v
	}
	if v, ok := m["e"].(string); ok {
		j.Exponent = v
	}
	if v, ok := m["x"].(string); ok {
		j.XCoordinate = v
	}
	if v, ok := m["y"].(string); ok {
		j.YCoordinate = v
	}
	return j
}

func (r *FederationResolver) populateResolverKeysFromKeyManager(ctx context.Context) {
	jwksMap, err := r.KeyManager.GetJWKS(ctx)
	if err != nil {
		return
	}
	keysArr, ok := jwksMap["keys"].([]interface{})
	if !ok {
		return
	}
	jwks := []JWK{}
	for _, ki := range keysArr {
		if m, ok := ki.(map[string]interface{}); ok {
			jwks = append(jwks, jwkFromKeyManagerMap(m))
		}
	}
	r.resolverKeys = &JWKSet{Keys: jwks}
}

func (r *FederationResolver) ensureResolverKeysFromSigningKey() {
	if r.resolverKeys != nil || r.signingKey == nil {
		return
	}
	sk, ok := r.signingKey.(*rsa.PrivateKey)
	if !ok {
		return
	}
	pub := &sk.PublicKey
	nBytes := pub.N.Bytes()
	eBytes := big.NewInt(int64(pub.E)).Bytes()
	j := JWK{
		KeyType:   "RSA",
		Use:       "sig",
		KeyID:     r.signingkid,
		Algorithm: "RS256",
		Modulus:   base64.RawURLEncoding.EncodeToString(nBytes),
		Exponent:  base64.RawURLEncoding.EncodeToString(eBytes),
	}
	r.resolverKeys = &JWKSet{Keys: []JWK{j}}
}

func (r *FederationResolver) generateFallbackResolverRSAKey() error {
	sk, genErr := rsa.GenerateKey(rand.Reader, 2048)
	if genErr != nil {
		return fmt.Errorf("failed to generate fallback RSA key: %w", genErr)
	}
	r.signingKey = sk
	timestamp := time.Now().UTC().Format("20060102T150405Z")
	r.signingkid = fmt.Sprintf("resolver-%s", timestamp)
	nBytes := sk.PublicKey.N.Bytes()
	eBytes := big.NewInt(int64(sk.PublicKey.E)).Bytes()
	j := JWK{
		KeyType:   "RSA",
		Use:       "sig",
		KeyID:     r.signingkid,
		Algorithm: "RS256",
		Modulus:   base64.RawURLEncoding.EncodeToString(nBytes),
		Exponent:  base64.RawURLEncoding.EncodeToString(eBytes),
	}
	r.resolverKeys = &JWKSet{Keys: []JWK{j}}
	return nil
}

func (r *FederationResolver) selectOrGenerateKeyManagerKey(ctx context.Context) (*keymanager.KeyMetadata, error) {
	keys, _ := r.KeyManager.ListKeys(ctx)
	var selected *keymanager.KeyMetadata
	for _, k := range keys {
		if k.Status == keymanager.KeyStatusActive {
			selected = k
			break
		}
	}
	if selected == nil && len(keys) > 0 {
		selected = keys[0]
	}
	if selected == nil {
		md, err := r.KeyManager.GenerateAndActivate(ctx, "resolver", "EC", "ES256")
		if err != nil {
			return nil, fmt.Errorf("failed to generate resolver key via KeyManager: %w", err)
		}
		selected = md
	}
	return selected, nil
}

func (r *FederationResolver) initializeKeysViaKeyManager(ctx context.Context) error {
	if err := r.KeyManager.LoadKeys(ctx); err != nil {
		log.Printf("[RESOLVER] warning: KeyManager.LoadKeys failed: %v", err)
	}
	selected, err := r.selectOrGenerateKeyManagerKey(ctx)
	if err != nil {
		return err
	}
	r.signingkid = selected.Kid
	if sk, err := r.KeyManager.GetSigningKey(ctx, r.signingkid); err == nil {
		r.signingKey = sk
	} else {
		log.Printf("[RESOLVER] warning: signing key not available from KeyManager: %v", err)
	}
	r.populateResolverKeysFromKeyManager(ctx)
	if r.resolverKeys == nil {
		r.ensureResolverKeysFromSigningKey()
	}
	if r.resolverKeys == nil {
		if err := r.generateFallbackResolverRSAKey(); err != nil {
			return err
		}
	}
	return nil
}

func (r *FederationResolver) initializeKeysFallbackRSA() error {
	signingKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("failed to generate RSA key: %w", err)
	}
	r.signingKey = signingKey
	timestamp := time.Now().UTC().Format("20060102T150405Z")
	r.signingkid = fmt.Sprintf("resolver-%s", timestamp)
	jwk := &JWK{
		KeyType:   "RSA",
		Use:       "sig",
		KeyID:     r.signingkid,
		Algorithm: "RS256",
	}
	r.resolverKeys = &JWKSet{Keys: []JWK{*jwk}}
	return nil
}
