// Package clone provides deep-copy helpers for string-keyed metadata maps and
// standard mutable container values ([]byte, []string, []any, map[string]any).
package clone

import (
	"bytes"
	"slices"
)

// Map returns a deep copy of src, or nil when src is empty.
func Map(src map[string]any) map[string]any {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = Value(v)
	}
	return dst
}

// Value deep-copies standard mutable metadata container values ([]byte,
// []string, []any, and map[string]any) and returns other values unchanged.
func Value(v any) any {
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
			out[i] = Value(item)
		}
		return out
	case map[string]any:
		return Map(x)
	default:
		return v
	}
}
