// Package util provides small shared internal helpers (deep-copying metadata
// containers and canonical structured logger construction).
package util

import (
	"bytes"
	"slices"
)

// CloneMap returns a deep copy of src, or nil when src is empty.
func CloneMap(src map[string]any) map[string]any {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = CloneValue(v)
	}
	return dst
}

// CloneValue deep-copies standard mutable metadata container values ([]byte,
// []string, []any, and map[string]any) and returns other values unchanged.
func CloneValue(v any) any {
	switch x := v.(type) {
	case []byte:
		return bytes.Clone(x)
	case []string:
		return slices.Clone(x)
	case []any:
		if x == nil {
			return []any(nil)
		}
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = CloneValue(item)
		}
		return out
	case map[string]any:
		return CloneMap(x)
	default:
		return v
	}
}
