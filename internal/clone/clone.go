// Package clone provides deep-copy helpers for string-keyed metadata maps and
// nested Go values shared across packet and hook packages.
package clone

import (
	"bytes"
	"reflect"
	"slices"
)

type visitKey struct {
	ptr uintptr
	typ reflect.Type
}

// Map returns a deep copy of src, or nil when src is empty.
func Map(src map[string]any) map[string]any {
	if len(src) == 0 {
		return nil
	}
	return cloneMap(src, make(map[visitKey]any))
}

// Value deep-copies mutable container values (slices and maps, with fast paths
// for []byte, []string, []any, and map[string]any) while safely preserving
// cyclic references, and returns immutable values unchanged.
func Value(v any) any {
	return cloneValue(v, nil)
}

func cloneMap(src map[string]any, seen map[visitKey]any) map[string]any {
	if len(src) == 0 {
		return nil
	}
	rv := reflect.ValueOf(src)
	key := visitKey{ptr: rv.Pointer(), typ: rv.Type()}
	if prev, ok := seen[key]; ok {
		return prev.(map[string]any)
	}
	dst := make(map[string]any, len(src))
	seen[key] = dst
	for k, v := range src {
		dst[k] = cloneValue(v, seen)
	}
	return dst
}

func cloneValue(v any, seen map[visitKey]any) any {
	if v == nil {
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
		if seen == nil {
			seen = make(map[visitKey]any)
		}
		rv := reflect.ValueOf(x)
		key := visitKey{ptr: rv.Pointer(), typ: rv.Type()}
		if prev, ok := seen[key]; ok {
			return prev
		}
		out := make([]any, len(x))
		seen[key] = out
		for i, item := range x {
			out[i] = cloneValue(item, seen)
		}
		return out
	case map[string]any:
		if len(x) == 0 {
			return map[string]any(nil)
		}
		if seen == nil {
			seen = make(map[visitKey]any)
		}
		return cloneMap(x, seen)
	}

	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Slice:
		if rv.IsNil() {
			return v
		}
		n := rv.Len()
		if n == 0 {
			return reflect.MakeSlice(rv.Type(), 0, 0).Interface()
		}
		if seen == nil {
			seen = make(map[visitKey]any)
		}
		key := visitKey{ptr: rv.Pointer(), typ: rv.Type()}
		if prev, ok := seen[key]; ok {
			return prev
		}
		out := reflect.MakeSlice(rv.Type(), n, n)
		seen[key] = out.Interface()
		elemKind := rv.Type().Elem().Kind()
		if elemKind == reflect.Slice || elemKind == reflect.Map || elemKind == reflect.Interface {
			for i := range n {
				cloned := cloneValue(rv.Index(i).Interface(), seen)
				if cloned != nil {
					out.Index(i).Set(reflect.ValueOf(cloned))
				}
			}
		} else {
			reflect.Copy(out, rv)
		}
		return out.Interface()

	case reflect.Map:
		if rv.IsNil() {
			return v
		}
		if rv.Len() == 0 {
			return reflect.MakeMap(rv.Type()).Interface()
		}
		if seen == nil {
			seen = make(map[visitKey]any)
		}
		key := visitKey{ptr: rv.Pointer(), typ: rv.Type()}
		if prev, ok := seen[key]; ok {
			return prev
		}
		out := reflect.MakeMapWithSize(rv.Type(), rv.Len())
		seen[key] = out.Interface()
		iter := rv.MapRange()
		for iter.Next() {
			val := iter.Value()
			cloned := cloneValue(val.Interface(), seen)
			if cloned == nil {
				out.SetMapIndex(iter.Key(), reflect.Zero(rv.Type().Elem()))
			} else {
				out.SetMapIndex(iter.Key(), reflect.ValueOf(cloned))
			}
		}
		return out.Interface()
	}

	return v
}
