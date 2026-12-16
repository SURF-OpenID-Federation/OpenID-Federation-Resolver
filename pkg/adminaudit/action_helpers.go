package adminaudit

func adminV1ConfigurationAction(method string, segs []string) string {
	if len(segs) >= 2 && segs[1] == "statement" {
		return "configuration.statement"
	}
	switch method {
	case "PUT":
		return "configuration.replace"
	case "PATCH":
		return "configuration.patch"
	}
	return ""
}

func adminV1KeysAction(method string, segs []string) string {
	if len(segs) >= 3 && segs[2] == "rotate" {
		return "keys.rotate"
	}
	if len(segs) == 1 {
		if method == "POST" {
			return "keys.create"
		}
		return ""
	}
	if method == "DELETE" {
		return "keys.delete"
	}
	return ""
}

func adminV1TokensAction(method string, segs []string) string {
	if len(segs) == 1 {
		if method == "POST" {
			return "tokens.create"
		}
		return ""
	}
	if method == "DELETE" {
		return "tokens.revoke"
	}
	return ""
}

func adminV1CacheAction(method string, segs []string) string {
	if len(segs) < 2 {
		return ""
	}
	switch segs[1] {
	case "clear-all":
		return "cache.clear_all"
	case "clear-entities":
		return "cache.clear_entities"
	case "clear-chains":
		return "cache.clear_chains"
	case "entity":
		if method == "DELETE" {
			return "cache.entity.delete"
		}
	case "chain":
		if method == "DELETE" {
			return "cache.chain.delete"
		}
	}
	return ""
}
