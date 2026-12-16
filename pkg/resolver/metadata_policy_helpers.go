package resolver

import "fmt"

type policyEntry struct {
	metadataPolicy map[string]interface{}
	metadata       map[string]interface{}
}

func leafMetadataFromChain(chain []CachedEntityStatement) map[string]interface{} {
	var leafMetadata map[string]interface{}
	if chain[0].ParsedClaims != nil {
		if md, ok := chain[0].ParsedClaims["metadata"].(map[string]interface{}); ok {
			leafMetadata = deepCopyAnyMap(md)
		}
	}
	if leafMetadata == nil {
		leafMetadata = make(map[string]interface{})
	}
	return leafMetadata
}

func collectPolicyEntries(chain []CachedEntityStatement) []policyEntry {
	var entries []policyEntry
	for i := len(chain) - 1; i >= 1; i-- {
		ce := chain[i]
		claims := ce.ParsedClaims
		if claims == nil {
			continue
		}
		iss, sub := ce.Issuer, ce.Subject
		if iss == "" {
			iss, _ = claims["iss"].(string)
		}
		if sub == "" {
			sub, _ = claims["sub"].(string)
		}
		if normalizeEntityID(iss) == normalizeEntityID(sub) {
			continue
		}
		entry := policyEntry{}
		if mp, ok := claims["metadata_policy"].(map[string]interface{}); ok {
			entry.metadataPolicy = deepCopyAnyMap(mp)
		}
		if md, ok := claims["metadata"].(map[string]interface{}); ok {
			entry.metadata = deepCopyAnyMap(md)
		}
		entries = append(entries, entry)
	}
	return entries
}

func mergeImmediateSuperiorMetadata(leafMetadata map[string]interface{}, entries []policyEntry) {
	if len(entries) == 0 {
		return
	}
	immediate := entries[len(entries)-1]
	if immediate.metadata == nil {
		return
	}
	for entityType, supVal := range immediate.metadata {
		supMap, ok := supVal.(map[string]interface{})
		if !ok {
			continue
		}
		if existing, ok := leafMetadata[entityType].(map[string]interface{}); ok {
			for k, v := range supMap {
				existing[k] = v
			}
			leafMetadata[entityType] = existing
		} else {
			leafMetadata[entityType] = deepCopyAnyMap(supMap)
		}
	}
}

func mergeChainPolicies(entries []policyEntry) (map[string]interface{}, error) {
	var mergedPolicy map[string]interface{}
	for _, entry := range entries {
		if entry.metadataPolicy == nil {
			continue
		}
		if mergedPolicy == nil {
			mergedPolicy = deepCopyAnyMap(entry.metadataPolicy)
			continue
		}
		merged, err := mergePoliciesMaps(mergedPolicy, entry.metadataPolicy)
		if err != nil {
			return nil, err
		}
		mergedPolicy = merged
	}
	return mergedPolicy, nil
}

func applyOneOfClaim(result map[string]interface{}, claimName string, oneRaw interface{}, entityType string) error {
	current, exists := result[claimName]
	if !exists {
		return nil
	}
	currentStr, ok := current.(string)
	if !ok {
		return nil
	}
	allowed := toStringSliceM(oneRaw)
	for _, a := range allowed {
		if a == currentStr {
			return nil
		}
	}
	return fmt.Errorf("metadata_policy: %s.%s value %q is not in one_of %v", entityType, claimName, currentStr, allowed)
}

func applySupersetOfClaim(result map[string]interface{}, claimName string, supRaw interface{}, entityType string) error {
	current, exists := result[claimName]
	if !exists {
		return nil
	}
	have := map[string]bool{}
	for _, s := range toStringSliceM(current) {
		have[s] = true
	}
	for _, need := range toStringSliceM(supRaw) {
		if !have[need] {
			return fmt.Errorf("metadata_policy: %s.%s does not satisfy superset_of (missing %q)", entityType, claimName, need)
		}
	}
	return nil
}

func applyClaimOperators(result map[string]interface{}, claimName string, ops map[string]interface{}, entityType string) error {
	if val, ok := ops["value"]; ok {
		result[claimName] = val
		return nil
	}
	if addRaw, ok := ops["add"]; ok {
		result[claimName] = unionStringSlicesM(toStringSliceM(result[claimName]), toStringSliceM(addRaw))
	}
	if defVal, ok := ops["default"]; ok {
		if _, exists := result[claimName]; !exists {
			result[claimName] = defVal
		}
	}
	if subRaw, ok := ops["subset_of"]; ok {
		if current, exists := result[claimName]; exists {
			result[claimName] = intersectStringSlicesM(toStringSliceM(current), toStringSliceM(subRaw))
		}
	}
	if oneRaw, ok := ops["one_of"]; ok {
		if err := applyOneOfClaim(result, claimName, oneRaw, entityType); err != nil {
			return err
		}
	}
	if supRaw, ok := ops["superset_of"]; ok {
		if err := applySupersetOfClaim(result, claimName, supRaw, entityType); err != nil {
			return err
		}
	}
	if ess, ok := ops["essential"].(bool); ok && ess {
		if _, exists := result[claimName]; !exists {
			return fmt.Errorf("metadata_policy: %s.%s is essential but missing", entityType, claimName)
		}
	}
	return nil
}
