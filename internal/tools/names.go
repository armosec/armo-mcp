package tools

import "github.com/armosec/armo-mcp/internal/contract"

// nameFilters adds each non-empty name to f under its backend filter name,
// matched in any letter case. params maps the tool parameter to its backend
// filter name and value.
func nameFilters(f map[string]any, params map[string][2]string) error {
	for param, kv := range params {
		v, err := contract.Name(param, kv[1])
		if err != nil {
			return err
		}
		if v != "" {
			f[kv[0]] = v
		}
	}
	return nil
}
