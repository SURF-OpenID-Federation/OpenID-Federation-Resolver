package main

import (
	"context"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"resolver/pkg/resolver"
)

func collectionUnsupportedParams(c *gin.Context) bool {
	return len(c.QueryArray("trust_mark_type")) > 0 || c.Query("trust_marked") != "" || c.Query("query") != "" || len(c.QueryArray("entity_claims")) > 0 || len(c.QueryArray("ui_claims")) > 0
}

func collectionTrustAnchor(c *gin.Context) (string, bool) {
	trustAnchor := c.Query("trust_anchor")
	if trustAnchor == "" {
		if config != nil && len(config.TrustAnchors) == 1 {
			return config.TrustAnchors[0], true
		}
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_request",
			"error_description": "Missing required parameter 'trust_anchor'",
		})
		return "", false
	}
	decodedTrustAnchor, err := url.QueryUnescape(trustAnchor)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_request",
			"error_description": "Invalid trust anchor parameter",
		})
		return "", false
	}
	if !isKnownTrustAnchor(decodedTrustAnchor) {
		c.JSON(http.StatusForbidden, gin.H{
			"error":             "invalid_trust_anchor",
			"error_description": "The Trust Anchor cannot be found or used",
		})
		return "", false
	}
	return decodedTrustAnchor, true
}

func collectionLimit(c *gin.Context) (int, bool) {
	limitStr := c.Query("limit")
	if limitStr == "" {
		return 0, true
	}
	lim, err := strconv.Atoi(limitStr)
	if err != nil || lim <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_request",
			"error_description": "Invalid 'limit' parameter",
		})
		return 0, false
	}
	return lim, true
}

func collectionRequestedTypes(entityTypes []string) map[string]bool {
	requestedTypes := make(map[string]bool)
	for _, et := range entityTypes {
		if et != "" {
			requestedTypes[et] = true
		}
	}
	return requestedTypes
}

func collectionEntityTypeList(metadata map[string]interface{}) []string {
	entityTypeList := make([]string, 0)
	if metadata != nil {
		for k := range metadata {
			entityTypeList = append(entityTypeList, k)
		}
	}
	sort.Strings(entityTypeList)
	return entityTypeList
}

func collectionMatchesTypes(entityTypeList []string, requestedTypes map[string]bool) bool {
	if len(requestedTypes) == 0 {
		return true
	}
	for _, et := range entityTypeList {
		if requestedTypes[et] {
			return true
		}
	}
	return false
}

func collectionEntityID(stmt *resolver.CachedEntityStatement, claims map[string]interface{}, fallback string) string {
	entityID := stmt.Subject
	if entityID != "" {
		return entityID
	}
	if sub, ok := claims["sub"].(string); ok {
		return sub
	}
	if iss, ok := claims["iss"].(string); ok {
		return iss
	}
	return fallback
}

func collectionUIInfos(metadata map[string]interface{}, entityTypeList []string, requestedTypes map[string]bool) map[string]interface{} {
	if metadata == nil {
		return nil
	}
	uiInfos := map[string]interface{}{}
	for _, et := range entityTypeList {
		if len(requestedTypes) > 0 && !requestedTypes[et] && et != "federation_entity" {
			continue
		}
		md, ok := metadata[et].(map[string]interface{})
		if !ok {
			continue
		}
		uiInfo := map[string]interface{}{}
		for _, key := range []string{"display_name", "description", "logo_uri", "policy_uri", "information_uri", "keywords"} {
			for mk, mv := range md {
				if mk == key || strings.HasPrefix(mk, key+"#") {
					uiInfo[mk] = mv
				}
			}
		}
		if len(uiInfo) > 0 {
			uiInfos[et] = uiInfo
		}
	}
	if len(uiInfos) == 0 {
		return nil
	}
	return uiInfos
}

func buildCollectionEntityInfo(stmt *resolver.CachedEntityStatement, id string, requestedTypes map[string]bool) map[string]interface{} {
	claims := stmt.ParsedClaims
	if claims == nil {
		return nil
	}
	metadata, _ := claims["metadata"].(map[string]interface{})
	entityTypeList := collectionEntityTypeList(metadata)
	if !collectionMatchesTypes(entityTypeList, requestedTypes) {
		return nil
	}
	info := map[string]interface{}{
		"entity_id":    collectionEntityID(stmt, claims, id),
		"entity_types": entityTypeList,
	}
	if uiInfos := collectionUIInfos(metadata, entityTypeList, requestedTypes); uiInfos != nil {
		info["ui_infos"] = uiInfos
	}
	if trustMarks, ok := claims["trust_marks"]; ok {
		info["trust_marks"] = trustMarks
	}
	return info
}

func collectCollectionEntities(ctx context.Context, trustAnchor string, requestedTypes map[string]bool) []map[string]interface{} {
	allEntityIDs := make(map[string]bool)
	collectEntitiesRecursively(ctx, fedResolver, trustAnchor, trustAnchor, allEntityIDs)
	delete(allEntityIDs, trustAnchor)

	entityIDs := make([]string, 0, len(allEntityIDs))
	for id := range allEntityIDs {
		entityIDs = append(entityIDs, id)
	}
	sort.Strings(entityIDs)

	entities := make([]map[string]interface{}, 0)
	for _, id := range entityIDs {
		stmt, err := fedResolver.ResolveEntity(ctx, id, trustAnchor, false)
		if err != nil {
			log.Printf("[COLLECTION] Failed to resolve entity %s: %v", id, err)
			continue
		}
		if info := buildCollectionEntityInfo(stmt, id, requestedTypes); info != nil {
			entities = append(entities, info)
		}
	}
	sort.Slice(entities, func(i, j int) bool {
		return normalizeCollectionEntityID(entities[i]) < normalizeCollectionEntityID(entities[j])
	})
	return entities
}

func paginateCollectionEntities(c *gin.Context, entities []map[string]interface{}, fromEntityID string, limit int) ([]map[string]interface{}, string, bool) {
	startIndex := 0
	if fromEntityID != "" {
		normFrom := normalizeCollectionString(fromEntityID)
		found := false
		for i, entity := range entities {
			if normalizeCollectionEntityID(entity) == normFrom {
				startIndex = i + 1
				found = true
				break
			}
		}
		if !found {
			c.JSON(http.StatusNotFound, gin.H{
				"error":             "entity_id_not_found",
				"error_description": "from_entity_id not found in result set",
			})
			return nil, "", false
		}
	}
	endIndex := len(entities)
	nextEntityID := ""
	if limit > 0 && startIndex+limit < len(entities) {
		endIndex = startIndex + limit
		if nextID, ok := entities[endIndex]["entity_id"].(string); ok {
			nextEntityID = nextID
		}
	}
	return entities[startIndex:endIndex], nextEntityID, true
}

func federationCollectionHandler(c *gin.Context) {
	if collectionUnsupportedParams(c) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "unsupported_parameter",
			"error_description": "one or more requested parameters are not supported",
		})
		return
	}
	decodedTrustAnchor, ok := collectionTrustAnchor(c)
	if !ok {
		return
	}
	limit, ok := collectionLimit(c)
	if !ok {
		return
	}
	requestedTypes := collectionRequestedTypes(c.QueryArray("entity_type"))
	ctx, cancel := context.WithTimeout(c.Request.Context(), 60*time.Second)
	defer cancel()

	entities := collectCollectionEntities(ctx, decodedTrustAnchor, requestedTypes)
	page, nextEntityID, ok := paginateCollectionEntities(c, entities, c.Query("from_entity_id"), limit)
	if !ok {
		return
	}
	response := gin.H{
		"entities":     page,
		"last_updated": time.Now().Unix(),
	}
	if nextEntityID != "" {
		response["next_entity_id"] = nextEntityID
	}
	c.JSON(http.StatusOK, response)
}

func normalizeCollectionString(value string) string {
	v := strings.TrimSpace(value)
	for strings.HasSuffix(v, "/") {
		v = strings.TrimSuffix(v, "/")
	}
	return v
}

func normalizeCollectionEntityID(entity map[string]interface{}) string {
	if val, ok := entity["entity_id"].(string); ok {
		return normalizeCollectionString(val)
	}
	return ""
}

func collectFederationMembers(ctx context.Context, trustAnchor string) ([]string, error) {
	members := membersFromCachedEntities(trustAnchor)
	members = membersFromCachedChains(members, trustAnchor)
	log.Printf("[FEDERATION_LIST] Collected %d federation members for trust anchor %s", len(members), trustAnchor)
	return members, nil
}

func collectEntitiesRecursively(ctx context.Context, fedResolver *resolver.FederationResolver, entityID, trustAnchor string, collected map[string]bool) {
	if collected[entityID] {
		return
	}
	log.Printf("[COLLECTION] Processing entity: %s", entityID)
	entity, err := fedResolver.ResolveEntity(ctx, entityID, trustAnchor, false)
	if err != nil {
		log.Printf("[COLLECTION] Failed to resolve entity %s: %v", entityID, err)
		return
	}
	collected[entityID] = true
	listEndpoint := resolveListEndpoint(ctx, fedResolver, entity, entityID, trustAnchor)
	log.Printf("[COLLECTION] Entity %s has list endpoint: %s", entityID, listEndpoint)
	if listEndpoint == "" {
		return
	}
	subordinates, err := fedResolver.QueryFederationListEndpoint(ctx, listEndpoint, "", "", "", "")
	if err != nil {
		log.Printf("[COLLECTION] Failed to query list endpoint %s: %v", listEndpoint, err)
		return
	}
	log.Printf("[COLLECTION] Entity %s has %d subordinates: %v", entityID, len(subordinates), subordinates)
	for _, subID := range subordinates {
		collectEntitiesRecursively(ctx, fedResolver, subID, trustAnchor, collected)
	}
}
