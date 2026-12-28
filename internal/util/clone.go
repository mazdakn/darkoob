// Package util provides small shared internal helpers (deep-copying metadata
// containers and canonical structured logger construction).
package util

import (
	"bytes"
	"reflect"
	"slices"
)

const maxCloneDepth = 64

// CloneMap returns a deep copy of src, or nil when src is empty.
// Cyclic or excessively deep containers are truncated to nil to prevent
// unbounded recursion.
func CloneMap(src map[string]any) map[string]any {
	if len(src) == 0 {
		return nil
	}
	return cloneMap(src, 0, 0, nil)
}

// CloneValue deep-copies standard mutable metadata container values ([]byte,
// []string, []any, and map[string]any) and returns other values unchanged.
// Cyclic or excessively deep containers are truncated to nil.
func CloneValue(v any) any {
	return cloneValue(v, 0, 0, nil)
}

// TrackContainer tracks visited container pointers during recursive traversal
// (CloneValue, CloneMap, FromGo) while avoiding map allocations on flat
// single-level containers. Callers must defer delete(nextActive, ptr) when
// nextActive != nil and !cycle.
func TrackContainer(ptr, rootPtr uintptr, active map[uintptr]struct{}) (nextRoot uintptr, nextActive map[uintptr]struct{}, cycle bool) {
	if rootPtr == 0 {
		return ptr, nil, false
	}
	if ptr == rootPtr {
		return rootPtr, active, true
	}
	if active == nil {
		active = make(map[uintptr]struct{}, 4)
	} else if _, seen := active[ptr]; seen {
		return rootPtr, active, true
	}
	active[ptr] = struct{}{}
	return rootPtr, active, false
}

func cloneMap(src map[string]any, depth int, rootPtr uintptr, active map[uintptr]struct{}) map[string]any {
	if len(src) == 0 || depth > maxCloneDepth {
		return nil
	}
	ptr := reflect.ValueOf(src).Pointer()
	nextRoot, nextActive, cycle := TrackContainer(ptr, rootPtr, active)
	if cycle {
		return nil
	}
	if nextActive != nil {
		defer delete(nextActive, ptr)
	}

	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = cloneValue(v, depth+1, nextRoot, nextActive)
	}
	return dst
}

func cloneValue(v any, depth int, rootPtr uintptr, active map[uintptr]struct{}) any {
	if depth > maxCloneDepth {
		return nil
	}
	switch x := v.(type) {
	case []byte:
		return bytes.Clone(x)
	case []string:
		return slices.Clone(x)
	case []any:
		if x == nil {
			return []any(nil)
		}
		if len(x) == 0 {
			return []any{}
		}
		ptr := reflect.ValueOf(x).Pointer()
		nextRoot, nextActive, cycle := TrackContainer(ptr, rootPtr, active)
		if cycle {
			return nil
		}
		if nextActive != nil {
			defer delete(nextActive, ptr)
		}

		out := make([]any, len(x))
		for i, item := range x {
			out[i] = cloneValue(item, depth+1, nextRoot, nextActive)
		}
		return out
	case map[string]any:
		cp := cloneMap(x, depth+1, rootPtr, active)
		if cp == nil && len(x) > 0 {
			return nil
		}
		return cp
	default:
		return v
	}
}
