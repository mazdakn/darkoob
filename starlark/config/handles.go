package config

import (
	"fmt"
	"hash/fnv"
	"math"
	"time"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"

	"github.com/mazdakn/darkoob/engine"
	dkstar "github.com/mazdakn/darkoob/starlark"
)

type endpointKind string

const (
	kindIO     endpointKind = "io"
	kindFanOut endpointKind = "fanout"
	kindRouter endpointKind = "router"
	kindChain  endpointKind = "chain"
)

// endpointHandle represents an IO module, IO reply endpoint (e.g. edge.reply),
// FanOut, or Chain in Starlark scripts.
type endpointHandle struct {
	module string
	reply  bool
	kind   endpointKind
}

var (
	_ starlark.Value      = (*endpointHandle)(nil)
	_ starlark.HasAttrs   = (*endpointHandle)(nil)
	_ starlark.Comparable = (*endpointHandle)(nil)
)

func (e *endpointHandle) String() string {
	if !e.reply {
		return e.module
	}
	return e.module + ".reply"
}
func (e *endpointHandle) Type() string         { return "endpoint" }
func (e *endpointHandle) Freeze()              {}
func (e *endpointHandle) Truth() starlark.Bool { return starlark.True }
func (e *endpointHandle) Hash() (uint32, error) {
	return hashString(string(e.kind) + ":" + e.String()), nil
}

func (e *endpointHandle) CompareSameType(op syntax.Token, y starlark.Value, _ int) (bool, error) {
	other := y.(*endpointHandle)
	eq := e.kind == other.kind && e.module == other.module && e.reply == other.reply
	switch op {
	case syntax.EQL:
		return eq, nil
	case syntax.NEQ:
		return !eq, nil
	default:
		return false, fmt.Errorf("endpoint does not support %s", op)
	}
}

func (e *endpointHandle) Attr(name string) (starlark.Value, error) {
	switch name {
	case "name":
		return starlark.String(e.module), nil
	case "reply":
		if e.kind != kindIO {
			return nil, starlark.NoSuchAttrError(fmt.Sprintf("%s %q has no attribute %q (reply is only supported on io modules)", e.kind, e.module, name))
		}
		if e.reply {
			return nil, starlark.NoSuchAttrError(fmt.Sprintf("endpoint %q already selects reply", e.String()))
		}
		return &endpointHandle{module: e.module, reply: true, kind: kindIO}, nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("endpoint %q has no attribute %q", e.String(), name))
	}
}

func (e *endpointHandle) AttrNames() []string {
	if e.kind == kindIO && !e.reply {
		return []string{"name", "reply"}
	}
	return []string{"name"}
}

// transformHandle wraps a compiled engine.Transformer in Starlark scripts.
type transformHandle struct {
	tx engine.Transformer
}

var (
	_ starlark.Value      = (*transformHandle)(nil)
	_ starlark.Comparable = (*transformHandle)(nil)
)

func (t *transformHandle) String() string        { return t.tx.Name() }
func (t *transformHandle) Type() string          { return "transform" }
func (t *transformHandle) Freeze()               {}
func (t *transformHandle) Truth() starlark.Bool  { return starlark.True }
func (t *transformHandle) Hash() (uint32, error) { return hashString("transform:" + t.tx.Name()), nil }

func (t *transformHandle) CompareSameType(op syntax.Token, y starlark.Value, _ int) (bool, error) {
	other := y.(*transformHandle)
	eq := t.tx.Name() == other.tx.Name()
	switch op {
	case syntax.EQL:
		return eq, nil
	case syntax.NEQ:
		return !eq, nil
	default:
		return false, fmt.Errorf("transform does not support %s", op)
	}
}

// opaqueHandle wraps an unhashable typed Go value (rule, peer, route) as a
// Starlark value.
type opaqueHandle[T any] struct {
	typ  string
	desc string
	val  T
}

func newOpaque[T any](typ, desc string, val T) *opaqueHandle[T] {
	return &opaqueHandle[T]{typ: typ, desc: desc, val: val}
}

func (h *opaqueHandle[T]) String() string        { return h.desc }
func (h *opaqueHandle[T]) Type() string          { return h.typ }
func (h *opaqueHandle[T]) Freeze()               {}
func (h *opaqueHandle[T]) Truth() starlark.Bool  { return starlark.True }
func (h *opaqueHandle[T]) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: %s", h.typ) }

func hashString(s string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return h.Sum32()
}

func unpackSequence[T any](v starlark.Value, parse func(starlark.Value) (T, error)) ([]T, error) {
	switch seq := v.(type) {
	case *starlark.List, starlark.Tuple:
		idx := seq.(starlark.Indexable)
		out := make([]T, idx.Len())
		for i := range idx.Len() {
			elem, err := parse(idx.Index(i))
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out[i] = elem
		}
		return out, nil
	default:
		elem, err := parse(v)
		if err != nil {
			return nil, err
		}
		return []T{elem}, nil
	}
}

func unpackDict(fnName string, d *starlark.Dict, pairs ...any) error {
	kwargs := make([]starlark.Tuple, 0, d.Len())
	for _, kv := range d.Items() {
		k, err := unpackString(kv[0])
		if err != nil {
			return fmt.Errorf("dict keys: %w", err)
		}
		kwargs = append(kwargs, starlark.Tuple{starlark.String(k), kv[1]})
	}
	return starlark.UnpackArgs(fnName, nil, kwargs, pairs...)
}

func unpackKwargsOnly(fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple, pairs ...any) error {
	if len(args) > 0 {
		return fmt.Errorf("%s: unexpected positional arguments (use keyword arguments)", fn.Name())
	}
	return starlark.UnpackArgs(fn.Name(), nil, kwargs, pairs...)
}

func unpackEndpoint(v starlark.Value) (*endpointHandle, error) {
	ep, ok := v.(*endpointHandle)
	if !ok {
		return nil, fmt.Errorf("expected endpoint, got %s", v.Type())
	}
	return ep, nil
}

func unpackTransform(v starlark.Value) (engine.Transformer, error) {
	th, ok := v.(*transformHandle)
	if !ok {
		return nil, fmt.Errorf("expected transform, got %s", v.Type())
	}
	return th.tx, nil
}

func unpackString(v starlark.Value) (string, error) {
	s, ok := v.(starlark.String)
	if !ok {
		return "", fmt.Errorf("must be a string, got %s", v.Type())
	}
	return string(s), nil
}

func unpackDuration(v starlark.Value) (time.Duration, error) {
	const maxSec = math.MaxInt64 / int64(time.Second)
	switch x := v.(type) {
	case starlark.String:
		d, err := time.ParseDuration(string(x))
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q: %w", string(x), err)
		}
		if d <= 0 {
			return 0, fmt.Errorf("duration must be positive, got %v", d)
		}
		return d, nil
	case starlark.Int:
		n, ok := x.Int64()
		if !ok || n <= 0 || n > maxSec {
			return 0, fmt.Errorf("duration out of range, got %s", x.String())
		}
		return time.Duration(n) * time.Second, nil
	case starlark.Float:
		f := float64(x)
		if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 || f > float64(maxSec) {
			return 0, fmt.Errorf("invalid duration %v", f)
		}
		d := time.Duration(f * float64(time.Second))
		if d <= 0 {
			return 0, fmt.Errorf("duration must be at least 1ns, got %v", f)
		}
		return d, nil
	default:
		return 0, fmt.Errorf("duration must be a duration string or seconds, got %s", v.Type())
	}
}

func unpackMetaDict(v starlark.Value) (map[string]any, error) {
	d, ok := v.(*starlark.Dict)
	if !ok {
		return nil, fmt.Errorf("expected dict, got %s", v.Type())
	}
	goVal, err := dkstar.ToGo(d)
	if err != nil {
		return nil, err
	}
	return goVal.(map[string]any), nil
}

// optUnpacker adapts a function into a starlark.Unpacker that treats None as
// unset (no-op).
type optUnpacker func(starlark.Value) error

func (u optUnpacker) Unpack(v starlark.Value) error {
	if v == starlark.None {
		return nil
	}
	return u(v)
}

func optParse[T any](dst *T, parse func(starlark.Value) (T, error)) starlark.Unpacker {
	return optUnpacker(func(v starlark.Value) error {
		val, err := parse(v)
		if err != nil {
			return err
		}
		*dst = val
		return nil
	})
}

func optList[T any](dst *[]T, parse func(starlark.Value) (T, error)) starlark.Unpacker {
	return optParse(dst, func(v starlark.Value) ([]T, error) {
		return unpackSequence(v, parse)
	})
}

func optOpaqueList[T any](dst *[]T, typ string) starlark.Unpacker {
	return optParse(dst, func(v starlark.Value) ([]T, error) {
		switch v.(type) {
		case *starlark.List, starlark.Tuple:
		default:
			return nil, fmt.Errorf("expected list of %s(...), got %s", typ, v.Type())
		}
		return unpackSequence(v, func(item starlark.Value) (T, error) {
			h, ok := item.(*opaqueHandle[T])
			if !ok {
				var zero T
				return zero, fmt.Errorf("expected %s(...), got %s", typ, item.Type())
			}
			return h.val, nil
		})
	})
}

func optParsedStrings[T any](dst *[]T, parse func(string) (T, error)) starlark.Unpacker {
	return optList(dst, func(item starlark.Value) (T, error) {
		s, err := unpackString(item)
		if err != nil {
			var zero T
			return zero, err
		}
		return parse(s)
	})
}

func optStrings(dst *[]string) starlark.Unpacker {
	return optList(dst, unpackString)
}

func optString(dst *string) starlark.Unpacker { return optParse(dst, unpackString) }

func optNonEmptyString(dst *string, name string) starlark.Unpacker {
	return optUnpacker(func(v starlark.Value) error {
		s, err := unpackString(v)
		if err != nil {
			return err
		}
		if s == "" {
			return fmt.Errorf("%s must not be empty", name)
		}
		*dst = s
		return nil
	})
}

func optBool(dst *bool) starlark.Unpacker {
	return optUnpacker(func(v starlark.Value) error {
		b, ok := v.(starlark.Bool)
		if !ok {
			return fmt.Errorf("must be a bool, got %s", v.Type())
		}
		*dst = bool(b)
		return nil
	})
}

func optBoolPtr(dst **bool) starlark.Unpacker {
	return optUnpacker(func(v starlark.Value) error {
		b, ok := v.(starlark.Bool)
		if !ok {
			return fmt.Errorf("must be a bool, got %s", v.Type())
		}
		val := bool(b)
		*dst = &val
		return nil
	})
}

func optBytes(dst *[]byte) starlark.Unpacker {
	return optParse(dst, func(v starlark.Value) ([]byte, error) {
		s, err := unpackString(v)
		return []byte(s), err
	})
}

func optBounded[T dkstar.Integer](dst *T, minVal, maxVal int64) starlark.Unpacker {
	return optParse(dst, func(v starlark.Value) (T, error) {
		return dkstar.UnpackBounded[T]("value", v, minVal, maxVal)
	})
}

func optPosInt(dst *int) starlark.Unpacker    { return optBounded(dst, 1, math.MaxInt) }
func optNonNegInt(dst *int) starlark.Unpacker { return optBounded(dst, 0, math.MaxInt) }

func optDur(dst *time.Duration) starlark.Unpacker {
	return optParse(dst, unpackDuration)
}
