package adminauth

import (
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func writePATWhoami(c *gin.Context, method string) bool {
	if method != string(AuthKindPAT) && method != string(AuthKindBreakGlass) {
		return false
	}
	a := TokenActorFromContext(c)
	prefix, _ := c.Get(AdminContextTokenPrefixKey)
	name, _ := c.Get(AdminContextTokenNameKey)
	c.JSON(http.StatusOK, gin.H{
		"auth_method":        method,
		"display_name":       a.Label(),
		"preferred_username": nil,
		"email":              nil,
		"sub":                a.Sub,
		"iss":                a.Iss,
		"token_prefix":       prefix,
		"token_name":         name,
	})
	return true
}

func writeUserInfoWhoami(c *gin.Context, claims map[string]interface{}) {
	c.JSON(http.StatusOK, gin.H{
		"auth_method":        "oidc_access_token",
		"display_name":       PickDisplayNameFromUserInfoClaims(claims),
		"preferred_username": stringClaim(claims, "preferred_username"),
		"email":              stringClaim(claims, "email"),
		"sub":                stringClaim(claims, "sub"),
	})
}

func writeJWTWhoami(c *gin.Context, mc jwt.MapClaims) {
	dn := PickDisplayNameFromJWTClaims(mc)
	sub, _ := mc["sub"].(string)
	email, _ := mc["email"].(string)
	pref, _ := mc["preferred_username"].(string)
	c.JSON(http.StatusOK, gin.H{
		"auth_method":        "oidc_bearer",
		"display_name":       dn,
		"preferred_username": pref,
		"email":              email,
		"sub":                sub,
	})
}

func rawBearerToken(c *gin.Context) string {
	authz := strings.TrimSpace(c.GetHeader("Authorization"))
	if strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		return strings.TrimSpace(authz[len("Bearer "):])
	}
	return getCookieValue(c, bearerCookieName())
}

func writeWhoamiFromContext(c *gin.Context) bool {
	if method, ok := c.Get(AdminContextAuthMethodKey); ok {
		if m, ok := method.(string); ok && writePATWhoami(c, m) {
			return true
		}
	}
	if v, ok := c.Get(AdminContextUserinfoClaimsKey); ok {
		if claims, ok := v.(map[string]interface{}); ok {
			writeUserInfoWhoami(c, claims)
			return true
		}
	}
	if v, ok := c.Get(AdminContextJWTClaimsKey); ok {
		if mc, ok := v.(jwt.MapClaims); ok {
			writeJWTWhoami(c, mc)
			return true
		}
	}
	return false
}

func writeWhoamiFromRequestTokens(c *gin.Context) bool {
	issuerConfigured := strings.TrimSpace(os.Getenv("ADMIN_AUTH_ISSUER")) != ""
	tok := strings.TrimSpace(c.GetHeader(AdminAccessTokenHeader()))
	if tok == "" {
		tok = getCookieValue(c, accessTokenCookieName())
	}
	if tok != "" && issuerConfigured {
		if claims, err := FetchUserInfoClaims(tok); err == nil {
			writeUserInfoWhoami(c, claims)
			return true
		}
	}
	if raw := rawBearerToken(c); raw != "" {
		token, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
		if err == nil {
			if mc, ok := token.Claims.(jwt.MapClaims); ok {
				writeJWTWhoami(c, mc)
				return true
			}
		}
	}
	return false
}

func writeAPIKeyWhoami(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"auth_method":        "api_key",
		"display_name":       nil,
		"preferred_username": nil,
		"email":              nil,
		"sub":                nil,
	})
}
