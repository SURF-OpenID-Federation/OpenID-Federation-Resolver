package adminauth

import (
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func verifyAudience(claims jwt.MapClaims, audience string) error {
	if audience == "" {
		return nil
	}
	aud, err := claims.GetAudience()
	if err != nil {
		return fmt.Errorf("invalid audience claim")
	}
	for _, a := range aud {
		if a == audience {
			return nil
		}
	}
	return fmt.Errorf("audience mismatch")
}

func verifyTemporalClaims(claims jwt.MapClaims, now time.Time) error {
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil || now.After(exp.Time) {
		return fmt.Errorf("token expired")
	}
	if nbf, err := claims.GetNotBefore(); err == nil && nbf != nil && now.Before(nbf.Time) {
		return fmt.Errorf("token not active yet")
	}
	return nil
}
