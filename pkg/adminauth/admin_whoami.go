package adminauth

import (
	"fmt"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// PickDisplayNameFromUserInfoClaims returns preferred_username, else email, else sub.
func PickDisplayNameFromUserInfoClaims(claims map[string]interface{}) string {
	if s := stringClaim(claims, "preferred_username"); s != "" {
		return s
	}
	if s := stringClaim(claims, "email"); s != "" {
		return s
	}
	return stringClaim(claims, "sub")
}

func stringClaim(claims map[string]interface{}, key string) string {
	v, ok := claims[key]
	if !ok || v == nil {
		return ""
	}
	switch s := v.(type) {
	case string:
		return s
	default:
		return fmt.Sprint(s)
	}
}

// HasOIDCAdminSession is true when the request was authenticated with UserInfo (access token) or a Bearer JWT, not API key alone.
func HasOIDCAdminSession(c *gin.Context) bool {
	_, okU := c.Get(AdminContextUserinfoClaimsKey)
	_, okJ := c.Get(AdminContextJWTClaimsKey)
	return okU || okJ
}

// BannerDisplayNameFromContext returns a label for the /admin banner from claims stored by AdminAuthMiddleware.
func BannerDisplayNameFromContext(c *gin.Context) string {
	if v, ok := c.Get(AdminContextUserinfoClaimsKey); ok {
		if claims, ok := v.(map[string]interface{}); ok {
			dn := PickDisplayNameFromUserInfoClaims(claims)
			if dn != "" {
				return dn
			}
			return "Signed in"
		}
	}
	if v, ok := c.Get(AdminContextJWTClaimsKey); ok {
		if mc, ok := v.(jwt.MapClaims); ok {
			dn := PickDisplayNameFromJWTClaims(mc)
			if dn != "" {
				return dn
			}
			return "Signed in"
		}
	}
	return ""
}

// HandleAdminWhoami returns the current admin identity for the banner (UserInfo or JWT claims).
// Expects to run behind the same auth as AdminAuthMiddleware (already passed).
func HandleAdminWhoami(c *gin.Context) {
	if writeWhoamiFromContext(c) {
		return
	}
	if writeWhoamiFromRequestTokens(c) {
		return
	}
	writeAPIKeyWhoami(c)
}

// PickDisplayNameFromJWTClaims returns preferred_username, email, or sub from JWT map claims.
func PickDisplayNameFromJWTClaims(mc jwt.MapClaims) string {
	if s, _ := mc["preferred_username"].(string); s != "" {
		return s
	}
	if s, _ := mc["email"].(string); s != "" {
		return s
	}
	if s, _ := mc["sub"].(string); s != "" {
		return s
	}
	return ""
}
