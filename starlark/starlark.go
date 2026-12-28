// Package starlark provides darkoob's sandboxed Starlark runtime, packet
// transformer (engine.Transformer), flow lifecycle hooks (on_create,
// on_established, on_expire), and Starlark/Go conversion and unpacking helpers.
package starlark

import (
	"fmt"
	"maps"
	"math"
	"reflect"
	"slices"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"

	"github.com/mazdakn/darkoob/net/proto"
)

const (
	maxToGoDepth   = 64
	maxToGoNodes   = 100_000
	maxFromGoDepth = 64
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

// Integer is the type constraint for integer targets accepted by UnpackBounded.
type Integer interface {
	~int | ~int8 | ~int16 | ~int32 | ~int64 |
		~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64
}

// UnpackInt64 converts a Starlark int to int64, rejecting non-ints and overflows.
func UnpackInt64(name string, v starlark.Value) (int64, error) {
	iv, ok := v.(starlark.Int)
	if !ok {
		return 0, fmt.Errorf("%s must be an int, got %s", name, v.Type())
	}
	n, ok := iv.Int64()
	if !ok {
		return 0, fmt.Errorf("%s integer overflow: %s", name, iv.String())
	}
	return n, nil
}

// UnpackBounded converts a Starlark int to T and verifies minVal <= n <= maxVal.
func UnpackBounded[T Integer](name string, v starlark.Value, minVal, maxVal int64) (T, error) {
	n, err := UnpackInt64(name, v)
	if err != nil {
		return 0, err
	}
	if n < minVal || n > maxVal {
		return 0, fmt.Errorf("%s value %d out of range [%d, %d]", name, n, minVal, maxVal)
	}
	return T(n), nil
}

// UnpackUint16 converts a Starlark int to uint16, validating [0, 65535].
func UnpackUint16(name string, v starlark.Value) (uint16, error) {
	return UnpackBounded[uint16](name, v, 0, math.MaxUint16)
}

// UnpackUint32 converts a Starlark int to uint32, validating [0, MaxUint32].
func UnpackUint32(name string, v starlark.Value) (uint32, error) {
	return UnpackBounded[uint32](name, v, 0, math.MaxUint32)
}

// UnpackProto converts a Starlark protocol name string ("tcp", "udp", ...) or
// integer [0, 255] into a proto.Proto.
func UnpackProto(name string, v starlark.Value) (proto.Proto, error) {
	switch x := v.(type) {
	case starlark.String:
		p, err := proto.Parse(string(x))
		if err != nil {
			return 0, fmt.Errorf("%s: %w", name, err)
		}
		return p, nil
	case starlark.Int:
		return UnpackBounded[proto.Proto](name, x, 0, math.MaxUint8)
	default:
		return 0, fmt.Errorf("%s must be a protocol name or int, got %s", name, v.Type())
	}
}

// ToGo converts a Starlark value into plain Go types (nil, bool, int, float64,
// string, []any, map[string]any). Cyclic containers, excessive nesting depth,
// and oversized container expansions return an error.
func ToGo(v starlark.Value) (any, error) {
	if v == nil {
		return nil, fmt.Errorf("nil starlark value")
	}
	if val, ok, err := scalarToGo(v); ok || err != nil {
		return val, err
	}
	var st toGoState
	return st.convert(v, 0)
}

func scalarToGo(v starlark.Value) (any, bool, error) {
	switch x := v.(type) {
	case starlark.NoneType:
		return nil, true, nil
	case starlark.Bool:
		return bool(x), true, nil
	case starlark.Int:
		i, ok := x.Int64()
		if !ok || i < math.MinInt || i > math.MaxInt {
			return nil, true, fmt.Errorf("integer %s out of int range", x.String())
		}
		return int(i), true, nil
	case starlark.Float:
		return float64(x), true, nil
	case starlark.String:
		return string(x), true, nil
	default:
		return nil, false, nil
	}
}

type toGoState struct {
	active map[any]struct{}
	nodes  int
}

func (s *toGoState) checkContainerSize(n int) error {
	if n > maxToGoNodes-s.nodes {
		return fmt.Errorf("starlark value exceeds maximum conversion size (%d nodes)", maxToGoNodes)
	}
	return nil
}

func (s *toGoState) markActive(container any) {
	if s.active == nil {
		s.active = make(map[any]struct{})
	}
	s.active[container] = struct{}{}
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

	if val, ok, err := scalarToGo(v); ok || err != nil {
		return val, err
	}

	switch x := v.(type) {
	case *starlark.List:
		if _, seen := s.active[x]; seen {
			return nil, fmt.Errorf("cyclic starlark list")
		}
		if err := s.checkContainerSize(x.Len()); err != nil {
			return nil, err
		}
		s.markActive(x)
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
		if err := s.checkContainerSize(len(x)); err != nil {
			return nil, err
		}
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
		if err := s.checkContainerSize(x.Len()); err != nil {
			return nil, err
		}
		s.markActive(x)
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

// FromGo converts a plain Go value into a Starlark value. Cyclic or
// excessively nested containers are truncated to starlark.None.
func FromGo(v any) starlark.Value {
	return fromGo(v, 0, 0, nil)
}

func trackFromGoContainer(ptr, rootPtr uintptr, active map[uintptr]struct{}) (uintptr, map[uintptr]struct{}, bool) {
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

func fromGo(v any, depth int, rootPtr uintptr, active map[uintptr]struct{}) starlark.Value {
	if depth > maxFromGoDepth {
		return starlark.None
	}
	switch x := v.(type) {
	case nil:
		return starlark.None
	case bool:
		return starlark.Bool(x)
	case int:
		return starlark.MakeInt(x)
	case int8:
		return starlark.MakeInt(int(x))
	case int16:
		return starlark.MakeInt(int(x))
	case int32:
		return starlark.MakeInt(int(x))
	case int64:
		return starlark.MakeInt64(x)
	case uint:
		return starlark.MakeUint(x)
	case uint8:
		return starlark.MakeUint(uint(x))
	case uint16:
		return starlark.MakeUint(uint(x))
	case uint32:
		return starlark.MakeUint64(uint64(x))
	case uint64:
		return starlark.MakeUint64(x)
	case float32:
		return starlark.Float(x)
	case float64:
		return starlark.Float(x)
	case string:
		return starlark.String(x)
	case []byte:
		return starlark.String(x)
	case []any:
		if len(x) == 0 {
			return starlark.NewList(nil)
		}
		ptr := reflect.ValueOf(x).Pointer()
		nextRoot, nextActive, cycle := trackFromGoContainer(ptr, rootPtr, active)
		if cycle {
			return starlark.None
		}
		if nextActive != nil {
			defer delete(nextActive, ptr)
		}
		elems := make([]starlark.Value, len(x))
		for i, item := range x {
			elems[i] = fromGo(item, depth+1, nextRoot, nextActive)
		}
		return starlark.NewList(elems)
	case []string:
		elems := make([]starlark.Value, len(x))
		for i, s := range x {
			elems[i] = starlark.String(s)
		}
		return starlark.NewList(elems)
	case map[string]any:
		return goMapToDictDepth(x, depth+1, rootPtr, active)
	default:
		return starlark.String(fmt.Sprint(x))
	}
}

func goMapToDictDepth(m map[string]any, depth int, rootPtr uintptr, active map[uintptr]struct{}) *starlark.Dict {
	d := starlark.NewDict(len(m))
	if len(m) == 0 || depth > maxFromGoDepth {
		return d
	}
	ptr := reflect.ValueOf(m).Pointer()
	nextRoot, nextActive, cycle := trackFromGoContainer(ptr, rootPtr, active)
	if cycle {
		return d
	}
	if nextActive != nil {
		defer delete(nextActive, ptr)
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		_ = d.SetKey(starlark.String(k), fromGo(m[k], depth, nextRoot, nextActive))
	}
	return d
}

func frozenDict(m map[string]any) *starlark.Dict {
	d := goMapToDictDepth(m, 0, 0, nil)
	d.Freeze()
	return d
}
