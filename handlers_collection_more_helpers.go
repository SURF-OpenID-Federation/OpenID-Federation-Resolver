package main

import (
	"context"
	"log"
	"strings"

	"resolver/pkg/resolver"
)

func appendUniqueMember(members []string, id, trustAnchor string) []string {
	if id == "" || id == trustAnchor {
		return members
	}
	for _, member := range members {
		if member == id {
			return members
		}
	}
	return append(members, id)
}

func membersFromCachedEntities(trustAnchor string) []string {
	members := []string{trustAnchor}
	for _, entity := range fedResolver.ListCachedEntities() {
		if entity.TrustAnchor == trustAnchor || strings.Contains(entity.FetchedFrom, trustAnchor) {
			members = appendUniqueMember(members, entity.EntityID, trustAnchor)
		}
	}
	return members
}

func membersFromCachedChains(members []string, trustAnchor string) []string {
	for _, chain := range fedResolver.ListCachedChains() {
		if chain.TrustAnchor == trustAnchor {
			members = appendUniqueMember(members, chain.EntityID, trustAnchor)
		}
	}
	return members
}

func listEndpointFallback(entity *resolver.CachedEntityStatement, entityID string) string {
	if entity == nil || entity.ParsedClaims == nil {
		return ""
	}
	metadata, ok := entity.ParsedClaims["metadata"].(map[string]interface{})
	if !ok {
		return ""
	}
	fed, ok := metadata["federation_entity"].(map[string]interface{})
	if !ok {
		return ""
	}
	enabled, ok := fed["federation_list_endpoint"].(bool)
	if ok && enabled {
		return strings.TrimRight(entityID, "/") + "/list"
	}
	return ""
}

func resolveListEndpoint(ctx context.Context, fedResolver *resolver.FederationResolver, entity *resolver.CachedEntityStatement, entityID, trustAnchor string) string {
	listEndpoint, err := fedResolver.ExtractFederationListEndpoint(entity)
	if err != nil {
		log.Printf("[COLLECTION] ExtractFederationListEndpoint failed for %s: %v", entityID, err)
		return listEndpointFallback(entity, entityID)
	}
	return listEndpoint
}
