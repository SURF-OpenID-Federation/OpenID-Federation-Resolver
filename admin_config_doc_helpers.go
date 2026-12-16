package main

import (
	"strings"

	"resolver/pkg/admin"
	"resolver/pkg/resolver"
)

func applySnapshotToConfigDoc(doc map[string]any, snap *resolver.Config) {
	if snap == nil {
		return
	}
	if len(snap.AuthorityHints) > 0 {
		doc["authority_hints"] = append([]string(nil), snap.AuthorityHints...)
	}
	if len(snap.TrustAnchors) > 0 {
		doc["trust_anchor_hints"] = append([]string(nil), snap.TrustAnchors...)
	}
	if len(snap.Crit) > 0 {
		doc["crit"] = append([]string(nil), snap.Crit...)
	}
	if len(snap.TrustMarks) > 0 {
		doc["trust_marks"] = snap.TrustMarks
	}
	if snap.MetadataOverlay != nil {
		doc["metadata"] = snap.MetadataOverlay
	}
}

func applyAdminOverlayToConfigDoc(doc map[string]any, ov *admin.ConfigurationOverlay) {
	if ov == nil {
		return
	}
	if ov.Lifetime >= 1 {
		doc["lifetime"] = ov.Lifetime
	}
	if ov.UpdatedAt > 0 {
		doc["updated_at"] = ov.UpdatedAt
	}
	if len(ov.Crit) > 0 {
		doc["crit"] = ov.Crit
	}
	if ov.Metadata != nil {
		doc["metadata"] = ov.Metadata
	}
	if ov.TrustMarks != nil {
		doc["trust_marks"] = ov.TrustMarks
	}
	if ov.AuthorityHints != nil {
		doc["authority_hints"] = ov.AuthorityHints
	}
	if ov.TrustAnchorHints != nil {
		doc["trust_anchor_hints"] = ov.TrustAnchorHints
	}
	for k, v := range ov.Extra {
		if reservedConfigKeys[k] {
			continue
		}
		doc[k] = v
	}
}

func ensureLiveMetadata(doc map[string]any) {
	if _, ok := doc["metadata"]; ok || fedResolver == nil {
		return
	}
	entityID := strings.TrimRight(fedResolver.EntityID(), "/")
	doc["metadata"] = map[string]any{
		"federation_entity":   liveFederationEntityMetadata(entityID),
		"federation_resolver": liveFederationResolverMetadata(entityID),
	}
}

func configDocEntityID() string {
	if fedResolver != nil {
		return fedResolver.EntityID()
	}
	return ""
}
