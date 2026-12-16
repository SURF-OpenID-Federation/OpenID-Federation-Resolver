package main

import (
	"encoding/json"
	"fmt"
)

func validateRuntimeOverlayLocks(base *RuntimeConfig, body []byte) error {
	var probe struct {
		EntityID    string  `json:"entity_id"`
		ServiceType string  `json:"service_type"`
		Port        *int    `json:"port"`
		KeysPath    *string `json:"keys_path"`
		DataPath    *string `json:"data_path"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if err := checkIdentityConflict(base, probe.EntityID, probe.ServiceType); err != nil {
		return err
	}
	if probe.Port != nil && *probe.Port != 0 && *probe.Port != base.Port {
		return fmt.Errorf("port cannot be changed via runtime config (ENV PORT=%d)", base.Port)
	}
	if probe.KeysPath != nil && *probe.KeysPath != "" && *probe.KeysPath != base.KeysPath {
		return fmt.Errorf("keys_path cannot be changed via runtime config")
	}
	if probe.DataPath != nil && *probe.DataPath != "" && *probe.DataPath != base.DataPath {
		return fmt.Errorf("data_path cannot be changed via runtime config")
	}
	return nil
}

func mergeJSONOverlay(base *RuntimeConfig, body []byte) (*RuntimeConfig, error) {
	baseBytes, err := json.Marshal(base)
	if err != nil {
		return nil, err
	}
	var merged map[string]interface{}
	if err := json.Unmarshal(baseBytes, &merged); err != nil {
		return nil, err
	}
	var overlay map[string]interface{}
	if err := json.Unmarshal(body, &overlay); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	for k, v := range overlay {
		merged[k] = v
	}
	outBytes, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	var out RuntimeConfig
	if err := json.Unmarshal(outBytes, &out); err != nil {
		return nil, err
	}
	applyLockedFields(&out, base)
	return &out, nil
}
