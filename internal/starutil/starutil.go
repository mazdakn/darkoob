// Package starutil provides shared Starlark interpreter options and
// Starlark-to-Go value conversion helpers used by config/starlark and
// hook/starlark.
package starutil

import (
	"fmt"
	"math"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"
)

const (
	maxToGoDepth = 64
	maxToGoNodes = 100_000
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
// for caller-specific Starlark value types. Cyclic containers, excessive
// nesting depth, and oversized container expansions return an error.
func ToGo(v starlark.Value, custom func(starlark.Value) (any, bool)) (any, error) {
	st := toGoState{
		custom: custom,
		active: make(map[any]struct{}),
	}
	return st.convert(v, 0)
}

type toGoState struct {
	custom func(starlark.Value) (any, bool)
	active map[any]struct{}
	nodes  int
}

func (s *toGoState) convert(v starlark.Value, depth int) (any, error) {
	if v == nil {
		return nil, fmt.Errorf("nil starlark value")
	}
	if depth > maxToGoDepth {
		return nil, fmt.Errorf("starlark value exceeds maximum nesting depth (%d)", maxToGoDepth)
	}
	s.nodes++
	if s.nodes > maxToGoNodes {
		return nil, fmt.Errorf("starlark value exceeds maximum conversion size (%d nodes)", maxToGoNodes)
	}

	if s.custom != nil {
		if converted, ok := s.custom(v); ok {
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
		if !ok || i < math.MinInt || i > math.MaxInt {
			return nil, fmt.Errorf("integer %s out of int range", x.String())
		}
		return int(i), nil
	case starlark.Float:
		return float64(x), nil
	case starlark.String:
		return string(x), nil
	case *starlark.List:
		if _, seen := s.active[x]; seen {
			return nil, fmt.Errorf("cyclic starlark list")
		}
		s.active[x] = struct{}{}
		defer delete(s.active, x)

		out := make([]any, x.Len())
		for i := range x.Len() {
			elem, err := s.convert(x.Index(i), depth+1)
			if err != nil {
				return nil, fmt.Errorf("list[%d]: %w", i, err)
			}
			out[i] = elem
		}
		return out, nil
	case starlark.Tuple:
		out := make([]any, len(x))
		for i, item := range x {
			elem, err := s.convert(item, depth+1)
			if err != nil {
				return nil, fmt.Errorf("tuple[%d]: %w", i, err)
			}
			out[i] = elem
		}
		return out, nil
	case *starlark.Dict:
		if _, seen := s.active[x]; seen {
			return nil, fmt.Errorf("cyclic starlark dict")
		}
		s.active[x] = struct{}{}
		defer delete(s.active, x)

		out := make(map[string]any, x.Len())
		for _, item := range x.Items() {
			k, ok := item[0].(starlark.String)
			if !ok {
				return nil, fmt.Errorf("dict keys must be strings, got %s", item[0].Type())
			}
			val, err := s.convert(item[1], depth+1)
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
