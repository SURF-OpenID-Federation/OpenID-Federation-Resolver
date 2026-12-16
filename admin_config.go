package main

import (
	"net/http"
	"strings"

	"resolver/pkg/admin"

	"github.com/gin-gonic/gin"
)

var reservedConfigKeys = map[string]bool{
	"entity_id": true, "lifetime": true, "updated_at": true, "etag": true,
	"authority_hints": true, "trust_anchor_hints": true, "metadata": true,
	"trust_marks": true, "trust_mark_issuers": true, "trust_mark_owners": true, "crit": true,
}

func adminConfigRead(c *gin.Context) {
	writeJSONETag(c, http.StatusOK, buildConfigurationDocument())
}

func adminConfigStatement(c *gin.Context) {
	if fedResolver == nil {
		admin.Conflict(c, "not_initialized", "resolver is not initialized")
		return
	}
	stmt, err := fedResolver.GetResolverEntityStatementWithContext(c.Request.Context())
	if err != nil {
		admin.ServerError(c, err.Error())
		return
	}
	c.Header("Content-Type", "application/entity-statement+jwt")
	c.Header("Cache-Control", "no-store")
	c.String(http.StatusOK, stmt)
}

func adminConfigReplace(c *gin.Context) {
	current := buildConfigurationDocument()
	if !requireIfMatch(c, configETag(current)) {
		return
	}
	body, ok := decodeJSONObject(c)
	if !ok {
		return
	}
	if err := persistConfiguration(body, true); err != nil {
		writeConfigPersistError(c, err)
		return
	}
	writeJSONETag(c, http.StatusOK, buildConfigurationDocument())
}

func adminConfigPatch(c *gin.Context) {
	current := buildConfigurationDocument()
	if !requireIfMatch(c, configETag(current)) {
		return
	}
	patch, ok := decodeJSONObject(c)
	if !ok {
		return
	}
	merged := admin.MergePatch(cloneMap(current), patch)
	delete(merged, "etag")
	delete(merged, "updated_at")
	if err := persistConfiguration(merged, false); err != nil {
		writeConfigPersistError(c, err)
		return
	}
	writeJSONETag(c, http.StatusOK, buildConfigurationDocument())
}

func writeConfigPersistError(c *gin.Context, err error) {
	if err == nil {
		return
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "entity_id"):
		admin.BadRequest(c, msg, "/entity_id")
	case strings.Contains(msg, "trust_mark_issuers") || strings.Contains(msg, "trust_mark_owners"):
		admin.InvalidFederationClaim(c, msg, "")
	case strings.Contains(msg, "federation_fetch_endpoint") || strings.Contains(msg, "federation_list_endpoint"):
		admin.InvalidFederationClaim(c, msg, "/metadata")
	default:
		admin.BadRequest(c, msg, "")
	}
}

func buildConfigurationDocument() map[string]any {
	doc := map[string]any{}
	entityID := configDocEntityID()
	if fedResolver != nil {
		applySnapshotToConfigDoc(doc, fedResolver.SnapshotConfig())
	} else if config != nil {
		if len(config.TrustAnchors) > 0 {
			doc["trust_anchor_hints"] = append([]string(nil), config.TrustAnchors...)
		}
	}
	if entityID == "" {
		entityID = getEnvWithDefault("RESOLVER_ENTITY_ID", "https://resolver.example.org")
	}
	doc["entity_id"] = strings.TrimRight(entityID, "/")
	doc["lifetime"] = admin.DefaultLifetime
	if adminStore != nil {
		applyAdminOverlayToConfigDoc(doc, adminStore.Configuration())
	}
	ensureLiveMetadata(doc)
	return doc
}

func liveFederationEntityMetadata(entityID string) map[string]any {
	md := map[string]any{
		"federation_resolve_endpoint":    entityID + "/api/v1/resolve",
		"federation_collection_endpoint": entityID + "/api/v1/collection",
	}
	name := "Federation Resolver"
	if fedResolver != nil {
		if snap := fedResolver.SnapshotConfig(); snap != nil {
			if n := strings.TrimSpace(snap.OrganizationName); n != "" {
				name = n
			}
			if u := strings.TrimSpace(snap.OrganizationURI); u != "" {
				md["organization_uri"] = u
			}
			if u := strings.TrimSpace(snap.LogoURI); u != "" {
				md["logo_uri"] = u
			}
			if len(snap.Contacts) > 0 {
				md["contacts"] = append([]string(nil), snap.Contacts...)
			}
		}
	}
	md["organization_name"] = name
	return md
}

func liveFederationResolverMetadata(entityID string) map[string]any {
	return map[string]any{
		"federation_resolve_endpoint":    entityID + "/api/v1/resolve",
		"federation_collection_endpoint": entityID + "/api/v1/collection",
	}
}

func persistConfiguration(body map[string]any, replace bool) error {
	if err := validatePersistBody(body); err != nil {
		return err
	}
	ov := basePersistOverlay(replace)
	if err := applyPersistBodyFields(ov, body, replace); err != nil {
		return err
	}
	if err := applyAdminOverlayToResolver(ov); err != nil {
		return err
	}
	if adminStore == nil {
		openAdminStore()
	}
	if adminStore != nil {
		return adminStore.SetConfiguration(ov)
	}
	return nil
}

func rejectSuperiorEndpoints(v any) error {
	raw, ok := v.(map[string]any)
	if !ok || raw == nil {
		return nil
	}
	for _, typ := range []string{"federation_entity", "federation_resolver"} {
		inner, _ := raw[typ].(map[string]any)
		if inner == nil {
			continue
		}
		if _, ok := inner["federation_fetch_endpoint"]; ok {
			return errString("federation_fetch_endpoint is not valid on a resolver")
		}
		if _, ok := inner["federation_list_endpoint"]; ok {
			return errString("federation_list_endpoint is not valid on a resolver")
		}
	}
	return nil
}

type errString string

func (e errString) Error() string { return string(e) }

func int64Val(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	default:
		return 0, false
	}
}

func asTypeMetadata(v any) map[string]map[string]any {
	raw, ok := v.(map[string]any)
	if !ok || raw == nil {
		return nil
	}
	out := make(map[string]map[string]any, len(raw))
	for k, inner := range raw {
		im, ok := inner.(map[string]any)
		if !ok {
			continue
		}
		out[k] = im
	}
	return out
}

func asObjectSlice(v any) []map[string]any {
	switch t := v.(type) {
	case []map[string]any:
		return t
	case []any:
		out := make([]map[string]any, 0, len(t))
		for _, x := range t {
			if m, ok := x.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}
