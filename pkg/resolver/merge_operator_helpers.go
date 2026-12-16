package resolver

import "fmt"

func mergeValueOperator(result map[string]interface{}, downVal interface{}) error {
	if upVal, exists := result["value"]; exists {
		if fmt.Sprintf("%v", upVal) != fmt.Sprintf("%v", downVal) {
			return fmt.Errorf("policy conflict on 'value' operator")
		}
	}
	result["value"] = downVal
	return nil
}

func mergeIntersectListOperator(result map[string]interface{}, key string, downVal interface{}, emptyMsg string) error {
	if upVal, exists := result[key]; exists {
		up, down := toStringSliceM(upVal), toStringSliceM(downVal)
		inter := intersectStringSlicesM(up, down)
		if len(up) > 0 && len(down) > 0 && len(inter) == 0 {
			return fmt.Errorf("%s", emptyMsg)
		}
		result[key] = inter
	} else {
		result[key] = toStringSliceM(downVal)
	}
	return nil
}

func mergeEssentialOperator(result map[string]interface{}, downVal interface{}) {
	if upEss, ok := result["essential"].(bool); ok && upEss {
		result["essential"] = true
	} else {
		result["essential"] = downVal
	}
}
