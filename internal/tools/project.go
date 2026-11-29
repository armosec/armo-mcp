package tools

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/armosec/armo-mcp/internal/shape"
)

// project shapes backend rows for a tool result: the caller's fields when given,
// every field when full, else the tool's summary set.
//
// A field name the caller asked for that no row has is never dropped silently,
// because the result would be rows of empty objects that read as real data.
// When none of the requested fields exist the call fails and names the fields
// the rows do have. When only some are missing the rows are returned with a
// note. A page with no rows cannot tell a wrong name from an absent one, so
// nothing is checked.
func project(raw []json.RawMessage, requested []string, full bool, summary []string) ([]map[string]any, string, error) {
	var note string
	if len(requested) > 0 {
		unknown, available, err := shape.Unknown(raw, requested)
		if err != nil {
			return nil, "", err
		}
		if len(unknown) > 0 {
			msg := fmt.Sprintf("fields not present on any returned record: %s; top-level fields these records have: %s (use dotted paths for nested fields)",
				strings.Join(unknown, ", "), strings.Join(available, ", "))
			if len(unknown) == len(requested) {
				return nil, "", fmt.Errorf("%s", msg)
			}
			note = msg
		}
	}
	items, err := shape.Project(raw, effectiveFields(requested, full, summary))
	if err != nil {
		return nil, "", err
	}
	return items, note, nil
}
