package main

import (
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"resolver/pkg/resolver"
)

func parseRegistrationJWT(raw string) (jwt.MapClaims, error) {
	token, err := jwt.Parse(raw, func(token *jwt.Token) (interface{}, error) {
		return nil, nil
	})
	if err != nil {
		parser := jwt.NewParser(jwt.WithoutClaimsValidation())
		token, _, err = parser.ParseUnverified(raw, jwt.MapClaims{})
		if err != nil {
			return nil, fmt.Errorf("failed to parse JWT: %w", err)
		}
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("invalid JWT claims")
	}
	return claims, nil
}

func validateRegistrationIdentity(claims jwt.MapClaims, entityID string) error {
	issuer, ok := claims["iss"].(string)
	if !ok {
		return fmt.Errorf("missing or invalid issuer claim")
	}
	subject, ok := claims["sub"].(string)
	if !ok {
		return fmt.Errorf("missing or invalid subject claim")
	}
	if issuer != subject {
		return fmt.Errorf("for trust anchor entity statements, issuer must equal subject")
	}
	if issuer != entityID {
		return fmt.Errorf("issuer %s does not match entity_id %s", issuer, entityID)
	}
	return nil
}

func validateRegistrationTimes(claims jwt.MapClaims) error {
	exp, ok := claims["exp"].(float64)
	if !ok {
		return fmt.Errorf("missing or invalid expiration claim")
	}
	if time.Now().After(time.Unix(int64(exp), 0)) {
		return fmt.Errorf("JWT has expired")
	}
	iat, ok := claims["iat"].(float64)
	if !ok {
		return fmt.Errorf("missing or invalid issued at claim")
	}
	if time.Now().Before(time.Unix(int64(iat), 0)) {
		return fmt.Errorf("JWT issued in the future")
	}
	return nil
}

func applyRegistrationClaims(registration *resolver.TrustAnchorRegistration, claims jwt.MapClaims, jwks *resolver.JWKSet) {
	registration.SigningKeys = jwks
	if metadata, ok := claims["metadata"].(map[string]interface{}); ok {
		registration.Metadata = metadata
	}
}
