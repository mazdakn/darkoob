// Package starutil provides shared Starlark interpreter options and
// Starlark-to-Go value conversion helpers used by config/starlark and
// hook/starlark.
package starutil

import (
	"fmt"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"
)

// FileOptions returns darkoob's standard sandboxed Starlark syntax options
// (sets, top-level control flow, and global reassignment enabled; while loops
// and recursion disabled).
func FileOptions() *syntax.FileOptions {
	return &syntax.FileOptions{
		Set:             true,
		TopLevelControl: true,
		GlobalReassign:  true,
		While:           false,
		Recursion:       false,
	}
}

// ToGo converts a Starlark value into plain Go types (nil, bool, int, float64,
// string, []any, map[string]any). When custom is non-nil, it is consulted first
// for caller-specific Starlark value types.
func ToGo(v starlark.Value, custom func(starlark.Value) (any, bool)) (any, error) {
	if custom != nil {
		if converted, ok := custom(v); ok {
			return converted, nil
		}
	}

	switch x := v.(type) {
	case starlark.NoneType:
		return nil, nil
	case starlark.Bool:
		return bool(x), nil
	case starlark.Int:
		i, ok := x.Int64()
		if !ok {
			return nil, fmt.Errorf("integer %s out of int64 range", x.String())
		}
		return int(i), nil
	case starlark.Float:
		return float64(x), nil
	case starlark.String:
		return string(x), nil
	case *starlark.List:
		out := make([]any, x.Len())
		for i := range x.Len() {
			elem, err := ToGo(x.Index(i), custom)
			if err != nil {
				return nil, fmt.Errorf("list[%d]: %w", i, err)
			}
			out[i] = elem
		}
		return out, nil
	case starlark.Tuple:
		out := make([]any, len(x))
		for i, item := range x {
			elem, err := ToGo(item, custom)
			if err != nil {
				return nil, fmt.Errorf("tuple[%d]: %w", i, err)
			}
			out[i] = elem
		}
		return out, nil
	case *starlark.Dict:
		out := make(map[string]any, x.Len())
		for _, item := range x.Items() {
			k, ok := item[0].(starlark.String)
			if !ok {
				return nil, fmt.Errorf("dict keys must be strings, got %s", item[0].Type())
			}
			val, err := ToGo(item[1], custom)
			if err != nil {
				return nil, fmt.Errorf("dict[%q]: %w", string(k), err)
			}
			out[string(k)] = val
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported starlark value type %s", v.Type())
	}
}
