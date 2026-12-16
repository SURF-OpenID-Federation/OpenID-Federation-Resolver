package resolver

func jwkFromInterfaceMap(m map[string]interface{}) JWK {
	j := JWK{}
	if v, ok := m["kty"].(string); ok {
		j.KeyType = v
	}
	if v, ok := m["kid"].(string); ok {
		j.KeyID = v
	}
	if v, ok := m["alg"].(string); ok {
		j.Algorithm = v
	}
	if v, ok := m["crv"].(string); ok {
		j.Curve = v
	}
	if v, ok := m["n"].(string); ok {
		j.Modulus = v
	}
	if v, ok := m["e"].(string); ok {
		j.Exponent = v
	}
	if v, ok := m["x"].(string); ok {
		j.XCoordinate = v
	}
	if v, ok := m["y"].(string); ok {
		j.YCoordinate = v
	}
	return j
}
