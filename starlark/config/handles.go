package config

import (
	"fmt"
	"hash/fnv"
	"math"
	"strings"
	"time"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/net/proto"
	dkstar "github.com/mazdakn/darkoob/starlark"
)

type endpointKind string

const (
	kindIO     endpointKind = "io"
	kindFanOut endpointKind = "fanout"
	kindChain  endpointKind = "chain"
)

// endpointHandle represents an IO module, IO port (e.g. edge.reply), FanOut,
// or Chain in Starlark scripts.
type endpointHandle struct {
	module string
	port   string
	kind   endpointKind
}

var (
	_ starlark.Value      = (*endpointHandle)(nil)
	_ starlark.HasAttrs   = (*endpointHandle)(nil)
	_ starlark.Comparable = (*endpointHandle)(nil)
)

func (e *endpointHandle) String() string {
	if e.port == "" {
		return e.module
	}
	return e.module + "." + e.port
}
func (e *endpointHandle) Type() string         { return "endpoint" }
func (e *endpointHandle) Freeze()              {}
func (e *endpointHandle) Truth() starlark.Bool { return starlark.True }
func (e *endpointHandle) Hash() (uint32, error) {
	return hashString(string(e.kind) + ":" + e.String()), nil
}

func (e *endpointHandle) CompareSameType(op syntax.Token, y starlark.Value, _ int) (bool, error) {
	other := y.(*endpointHandle)
	eq := e.kind == other.kind && e.module == other.module && e.port == other.port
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
	if name == "name" {
		return starlark.String(e.module), nil
	}
	if name == "port" {
		if e.kind != kindIO {
			return nil, starlark.NoSuchAttrError(fmt.Sprintf("%s %q does not support named ports", e.kind, e.module))
		}
		if e.port != "" {
			return starlark.String(e.port), nil
		}
		return starlark.NewBuiltin("endpoint.port", e.portMethod), nil
	}
	if e.kind != kindIO {
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("%s %q has no attribute %q (ports are only supported on io modules)", e.kind, e.module, name))
	}
	if e.port != "" {
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("endpoint %q already selects port %q", e.String(), e.port))
	}
	return &endpointHandle{module: e.module, port: name, kind: kindIO}, nil
}

func (e *endpointHandle) AttrNames() []string {
	if e.kind != kindIO {
		return []string{"name"}
	}
	if e.port == "" {
		return []string{"name", "port", "reply"}
	}
	return []string{"name", "port"}
}

func (e *endpointHandle) portMethod(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var portName string
	if err := starlark.UnpackArgs("port", args, kwargs, "name", &portName); err != nil {
		return nil, err
	}
	if portName == "" {
		return nil, fmt.Errorf("port name must not be empty")
	}
	if strings.Contains(portName, ".") {
		return nil, fmt.Errorf("port name %q must not contain '.'", portName)
	}
	return &endpointHandle{module: e.module, port: portName, kind: kindIO}, nil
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

func unpackSequence[T any](v starlark.Value, allowSingle bool, expected string, parse func(starlark.Value) (T, error)) ([]T, error) {
	switch x := v.(type) {
	case *starlark.List:
		out := make([]T, x.Len())
		for i := range x.Len() {
			elem, err := parse(x.Index(i))
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out[i] = elem
		}
		return out, nil
	case starlark.Tuple:
		out := make([]T, len(x))
		for i, item := range x {
			elem, err := parse(item)
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out[i] = elem
		}
		return out, nil
	default:
		if !allowSingle {
			return nil, fmt.Errorf("expected %s, got %s", expected, v.Type())
		}
		elem, err := parse(v)
		if err != nil {
			return nil, err
		}
		return []T{elem}, nil
	}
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

func unpackDurationBound(name string, v starlark.Value, allowZero bool) (time.Duration, error) {
	const maxSec = math.MaxInt64 / int64(time.Second)
	switch x := v.(type) {
	case starlark.String:
		d, err := time.ParseDuration(string(x))
		if err != nil {
			return 0, fmt.Errorf("%s: invalid duration %q: %w", name, string(x), err)
		}
		if d < 0 || (!allowZero && d == 0) {
			return 0, fmt.Errorf("%s must be positive, got %v", name, d)
		}
		return d, nil
	case starlark.Int:
		n, ok := x.Int64()
		if !ok || n < 0 || (!allowZero && n == 0) || n > maxSec {
			return 0, fmt.Errorf("%s out of range, got %s", name, x.String())
		}
		return time.Duration(n) * time.Second, nil
	case starlark.Float:
		f := float64(x)
		if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || (!allowZero && f == 0) || f > float64(maxSec) {
			return 0, fmt.Errorf("%s: invalid duration %v", name, f)
		}
		if f == 0 {
			return 0, nil
		}
		d := time.Duration(f * float64(time.Second))
		if d <= 0 {
			return 0, fmt.Errorf("%s must be at least 1ns, got %v", name, f)
		}
		return d, nil
	default:
		return 0, fmt.Errorf("%s must be a duration string or seconds, got %s", name, v.Type())
	}
}

func unpackStringList(v starlark.Value) ([]string, error) {
	return unpackSequence(v, true, "string or list of strings", unpackString)
}

func unpackPortList(v starlark.Value) ([]uint16, error) {
	return unpackSequence(v, true, "port or list of ports", func(item starlark.Value) (uint16, error) {
		return dkstar.UnpackUint16("port", item)
	})
}

func unpackUint8List(v starlark.Value) ([]uint8, error) {
	return unpackSequence(v, true, "uint8 or list of uint8", func(item starlark.Value) (uint8, error) {
		return dkstar.UnpackBounded[uint8]("value", item, 0, math.MaxUint8)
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
		var val bool
		if err := optBool(&val).Unpack(v); err != nil {
			return err
		}
		*dst = &val
		return nil
	})
}

func unpackProtoList(v starlark.Value) ([]proto.Proto, error) {
	return unpackSequence(v, true, "protocol or list of protocols", func(item starlark.Value) (proto.Proto, error) {
		return dkstar.UnpackProto("proto", item)
	})
}

func unpackParsedStrings[T any](v starlark.Value, parse func(string) (T, error)) ([]T, error) {
	names, err := unpackStringList(v)
	if err != nil {
		return nil, err
	}
	out := make([]T, len(names))
	for i, s := range names {
		parsed, err := parse(s)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w", i, err)
		}
		out[i] = parsed
	}
	return out, nil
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

func optList[T any](dst *[]T, allowSingle bool, expected string, parse func(starlark.Value) (T, error)) starlark.Unpacker {
	return optParse(dst, func(v starlark.Value) ([]T, error) {
		return unpackSequence(v, allowSingle, expected, parse)
	})
}

func optOpaqueList[T any](dst *[]T, typ string) starlark.Unpacker {
	return optList(dst, false, "list of "+typ+"(...)", func(item starlark.Value) (T, error) {
		h, ok := item.(*opaqueHandle[T])
		if !ok {
			var zero T
			return zero, fmt.Errorf("expected %s(...), got %s", typ, item.Type())
		}
		return h.val, nil
	})
}

func optParsedStrings[T any](dst *[]T, parse func(string) (T, error)) starlark.Unpacker {
	return optParse(dst, func(v starlark.Value) ([]T, error) { return unpackParsedStrings(v, parse) })
}

func optString(dst *string) starlark.Unpacker { return optParse(dst, unpackString) }

func optFlag[T any](dst *T, set *bool, parse func(starlark.Value) (T, error)) starlark.Unpacker {
	return optUnpacker(func(v starlark.Value) error {
		val, err := parse(v)
		if err != nil {
			return err
		}
		*dst = val
		*set = true
		return nil
	})
}

func optStringFlag(dst *string, set *bool) starlark.Unpacker {
	return optFlag(dst, set, unpackString)
}

func optInt64Flag(dst *int64, set *bool) starlark.Unpacker {
	return optFlag(dst, set, func(v starlark.Value) (int64, error) {
		return dkstar.UnpackInt64("value", v)
	})
}

func optBytes(dst *[]byte) starlark.Unpacker {
	return optParse(dst, func(v starlark.Value) ([]byte, error) {
		s, err := unpackString(v)
		return []byte(s), err
	})
}

func optEndpoint(dst **endpointHandle) starlark.Unpacker { return optParse(dst, unpackEndpoint) }

func optBounded[T dkstar.Integer](dst *T, minVal, maxVal int64) starlark.Unpacker {
	return optParse(dst, func(v starlark.Value) (T, error) {
		return dkstar.UnpackBounded[T]("value", v, minVal, maxVal)
	})
}

func optPosInt(dst *int) starlark.Unpacker       { return optBounded(dst, 1, math.MaxInt) }
func optNonNegInt(dst *int) starlark.Unpacker    { return optBounded(dst, 0, math.MaxInt) }
func optPosUint16(dst *uint16) starlark.Unpacker { return optBounded(dst, 1, math.MaxUint16) }
func optPosUint32(dst *uint32) starlark.Unpacker { return optBounded(dst, 1, math.MaxUint32) }
func optUint64(dst *uint64, minVal int64) starlark.Unpacker {
	return optBounded(dst, minVal, math.MaxInt64)
}

// optLimitInt unpacks a non-negative Starlark capacity cap into a Go config
// field that uses 0 for its safe default and -1 for unlimited: Starlark 0 maps
// to -1 (unlimited), while omitting the argument or passing None leaves *dst
// at 0 (default).
func optLimitInt(dst *int) starlark.Unpacker {
	return optUnpacker(func(v starlark.Value) error {
		n, err := dkstar.UnpackBounded[int]("value", v, 0, math.MaxInt)
		if err != nil {
			return err
		}
		if n == 0 {
			*dst = -1
		} else {
			*dst = n
		}
		return nil
	})
}

func optPosDur(dst *time.Duration) starlark.Unpacker {
	return optParse(dst, func(v starlark.Value) (time.Duration, error) {
		return unpackDurationBound("duration", v, false)
	})
}

func optNonNegDur(dst *time.Duration) starlark.Unpacker {
	return optParse(dst, func(v starlark.Value) (time.Duration, error) {
		return unpackDurationBound("duration", v, true)
	})
}
