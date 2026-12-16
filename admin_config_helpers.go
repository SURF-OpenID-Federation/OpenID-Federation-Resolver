package main

import (
	"strings"

	"resolver/pkg/admin"
)

func applyPersistBodyFields(ov *admin.ConfigurationOverlay, body map[string]any, replace bool) error {
	if err := applyPersistLifetime(ov, body, replace); err != nil {
		return err
	}
	applyPersistStringSlices(ov, body, replace)
	applyPersistObjects(ov, body, replace)
	applyPersistExtra(ov, body)
	return nil
}

func validatePersistBody(body map[string]any) error {
	env := envRuntimeConfig()
	lockedID := strings.TrimRight(env.EntityID, "/")
	if raw, ok := body["entity_id"].(string); ok && strings.TrimSpace(raw) != "" && !admin.EntityIDsEqual(raw, lockedID) {
		return errString("entity_id cannot be changed after initialization")
	}
	if _, ok := body["trust_mark_issuers"]; ok {
		return errString("trust_mark_issuers is only valid on a trust_anchor")
	}
	if _, ok := body["trust_mark_owners"]; ok {
		return errString("trust_mark_owners is only valid on a trust_anchor")
	}
	return rejectSuperiorEndpoints(body["metadata"])
}

func basePersistOverlay(replace bool) *admin.ConfigurationOverlay {
	ov := &admin.ConfigurationOverlay{}
	if !replace && adminStore != nil {
		if cur := adminStore.Configuration(); cur != nil {
			cp := *cur
			ov = &cp
		}
	}
	return ov
}

func applyPersistLifetime(ov *admin.ConfigurationOverlay, body map[string]any, replace bool) error {
	if v, ok := int64Val(body["lifetime"]); ok {
		if v < 1 {
			return errString("lifetime must be a positive number of seconds")
		}
		ov.Lifetime = v
	} else if replace {
		ov.Lifetime = admin.DefaultLifetime
	}
	return nil
}

func applyPersistStringSlices(ov *admin.ConfigurationOverlay, body map[string]any, replace bool) {
	if v, exists := body["authority_hints"]; exists {
		ov.AuthorityHints, _ = stringSlice(v)
	} else if replace {
		ov.AuthorityHints = []string{}
	}
	if v, exists := body["trust_anchor_hints"]; exists {
		ov.TrustAnchorHints, _ = stringSlice(v)
	} else if replace {
		ov.TrustAnchorHints = []string{}
	}
	if v, exists := body["crit"]; exists {
		ov.Crit, _ = stringSlice(v)
	} else if replace {
		ov.Crit = nil
	}
}

func applyPersistObjects(ov *admin.ConfigurationOverlay, body map[string]any, replace bool) {
	if v, exists := body["metadata"]; exists {
		ov.Metadata = asTypeMetadata(v)
	} else if replace {
		ov.Metadata = nil
	}
	if v, exists := body["trust_marks"]; exists {
		ov.TrustMarks = asObjectSlice(v)
	} else if replace {
		ov.TrustMarks = nil
	}
}

func applyPersistExtra(ov *admin.ConfigurationOverlay, body map[string]any) {
	extra := map[string]any{}
	for k, v := range body {
		if reservedConfigKeys[k] {
			continue
		}
		extra[k] = v
	}
	ov.Extra = extra
}
