package resolver

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

func (r *FederationResolver) rawJWKSFromEntity(entity *CachedEntityStatement) (interface{}, error) {
	if jwksRaw, ok := entity.ParsedClaims["jwks"]; ok {
		return jwksRaw, nil
	}
	metadata, ok := entity.ParsedClaims["metadata"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("no metadata found")
	}
	federationEntity, ok := metadata["federation_entity"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("no federation_entity metadata found")
	}
	jwksRaw, ok := federationEntity["jwks"]
	if !ok {
		return nil, fmt.Errorf("no jwks found in federation_entity metadata")
	}
	return jwksRaw, nil
}

func jwksFromJWTString(jwksStr string) (*JWKSet, bool) {
	if strings.Count(jwksStr, ".") != 2 {
		return nil, false
	}
	parts := strings.Split(jwksStr, ".")
	if len(parts) != 3 {
		return nil, false
	}
	payload, decodeErr := base64.RawURLEncoding.DecodeString(parts[1])
	if decodeErr != nil {
		return nil, false
	}
	var jwks JWKSet
	if unmarshalErr := json.Unmarshal(payload, &jwks); unmarshalErr != nil {
		return nil, false
	}
	return &jwks, true
}
