// Package starlark provides a Starlark frontend that evaluates sandboxed
// pipeline scripts into darkoob's format-agnostic *config.Spec Graph IR.
package starlark

import (
	"fmt"
	"hash/fnv"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/config"
)

type endpointKind string

const (
	kindIO     endpointKind = "io"
	kindFanOut endpointKind = "fanout"
	kindChain  endpointKind = "chain"
)

// endpointHandle is a first-class Starlark value representing an IO module,
// IO port (e.g. edge.reply), FanOut, or Chain endpoint.
type endpointHandle struct {
	ref  config.EndpointRef
	kind endpointKind
}

var (
	_ starlark.Value    = (*endpointHandle)(nil)
	_ starlark.HasAttrs = (*endpointHandle)(nil)
)

func (e *endpointHandle) String() string        { return e.ref.String() }
func (e *endpointHandle) Type() string          { return "endpoint" }
func (e *endpointHandle) Freeze()               {}
func (e *endpointHandle) Truth() starlark.Bool  { return starlark.True }
func (e *endpointHandle) Hash() (uint32, error) { return hashString(string(e.kind) + ":" + e.ref.String()), nil }

func (e *endpointHandle) Attr(name string) (starlark.Value, error) {
	if name == "name" {
		return starlark.String(e.ref.Module), nil
	}
	if name == "port" {
		if e.kind != kindIO {
			return nil, fmt.Errorf("%s %q does not support named ports", e.kind, e.ref.Module)
		}
		if e.ref.Port != "" {
			return starlark.String(e.ref.Port), nil
		}
		return starlark.NewBuiltin("endpoint.port", e.portMethod), nil
	}
	if e.kind != kindIO {
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("%s %q has no attribute %q (ports are only supported on io modules)", e.kind, e.ref.Module, name))
	}
	if e.ref.Port != "" {
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("endpoint %q already selects port %q", e.ref.String(), e.ref.Port))
	}
	return &endpointHandle{
		ref:  config.EndpointRef{Module: e.ref.Module, Port: name},
		kind: kindIO,
	}, nil
}

func (e *endpointHandle) AttrNames() []string {
	if e.kind == kindIO && e.ref.Port == "" {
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
	return &endpointHandle{
		ref:  config.EndpointRef{Module: e.ref.Module, Port: portName},
		kind: kindIO,
	}, nil
}

// transformHandle is a first-class Starlark value representing either a named
// transformer or an inline transformer specification.
type transformHandle struct {
	ref config.TransformRef
}

var _ starlark.Value = (*transformHandle)(nil)

func (t *transformHandle) String() string {
	if t.ref.Inline != nil {
		return fmt.Sprintf("inline_transform(%s)", t.ref.Inline.Type)
	}
	return t.ref.Ref
}
func (t *transformHandle) Type() string         { return "transform" }
func (t *transformHandle) Freeze()              {}
func (t *transformHandle) Truth() starlark.Bool { return starlark.True }
func (t *transformHandle) Hash() (uint32, error) {
	if t.ref.Inline != nil {
		return 0, fmt.Errorf("unhashable type: inline transform")
	}
	return hashString("transform:" + t.ref.Ref), nil
}

// hookHandle is a first-class Starlark value representing either a named hook
// or an inline hook specification.
type hookHandle struct {
	ref config.HookRef
}

var _ starlark.Value = (*hookHandle)(nil)

func (h *hookHandle) String() string {
	if h.ref.Inline != nil {
		return fmt.Sprintf("inline_hook(%s)", h.ref.Inline.Type)
	}
	return h.ref.Ref
}
func (h *hookHandle) Type() string         { return "hook" }
func (h *hookHandle) Freeze()              {}
func (h *hookHandle) Truth() starlark.Bool { return starlark.True }
func (h *hookHandle) Hash() (uint32, error) {
	if h.ref.Inline != nil {
		return 0, fmt.Errorf("unhashable type: inline hook")
	}
	return hashString("hook:" + h.ref.Ref), nil
}

// routeHandle represents a single route entry created by route(...) for a
// routed FanOut.
type routeHandle struct {
	spec config.RouteSpec
}

var _ starlark.Value = (*routeHandle)(nil)

func (r *routeHandle) String() string        { return fmt.Sprintf("route(to=%s)", r.spec.To.String()) }
func (r *routeHandle) Type() string          { return "route" }
func (r *routeHandle) Freeze()               {}
func (r *routeHandle) Truth() starlark.Bool  { return starlark.True }
func (r *routeHandle) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: route") }

func hashString(s string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return h.Sum32()
}

func toEndpointRef(v starlark.Value) (config.EndpointRef, error) {
	switch x := v.(type) {
	case *endpointHandle:
		return x.ref, nil
	case starlark.String:
		return config.ParseEndpointRef(string(x))
	default:
		return config.EndpointRef{}, fmt.Errorf("expected endpoint or string, got %s", v.Type())
	}
}

func toTransformRef(v starlark.Value) (config.TransformRef, error) {
	switch x := v.(type) {
	case *transformHandle:
		return x.ref, nil
	case starlark.String:
		if string(x) == "" {
			return config.TransformRef{}, fmt.Errorf("transform name must not be empty")
		}
		return config.TransformRef{Ref: string(x)}, nil
	case *starlark.Dict:
		goVal, err := starlarkToGo(x)
		if err != nil {
			return config.TransformRef{}, err
		}
		m, ok := goVal.(map[string]any)
		if !ok {
			return config.TransformRef{}, fmt.Errorf("inline transform must be a dict")
		}
		typ, _ := m["type"].(string)
		if typ == "" {
			return config.TransformRef{}, fmt.Errorf("inline transform dict must specify string field %q", "type")
		}
		cfg := make(map[string]any, len(m))
		if nested, hasNested := m["config"]; hasNested {
			nestedMap, ok := nested.(map[string]any)
			if !ok {
				return config.TransformRef{}, fmt.Errorf("inline transform %q config must be a dict", typ)
			}
			for k, val := range nestedMap {
				cfg[k] = val
			}
		}
		for k, val := range m {
			if k == "type" || k == "config" {
				continue
			}
			cfg[k] = val
		}
		return config.TransformRef{
			Inline: &config.ModuleSpec{
				Type:   typ,
				Config: cfg,
			},
		}, nil
	default:
		return config.TransformRef{}, fmt.Errorf("expected transform handle, string, or inline dict, got %s", v.Type())
	}
}

func toHookRef(v starlark.Value) (config.HookRef, error) {
	switch x := v.(type) {
	case *hookHandle:
		return x.ref, nil
	case starlark.String:
		if string(x) == "" {
			return config.HookRef{}, fmt.Errorf("hook name must not be empty")
		}
		return config.HookRef{Ref: string(x)}, nil
	case *starlark.Dict:
		goVal, err := starlarkToGo(x)
		if err != nil {
			return config.HookRef{}, err
		}
		m, ok := goVal.(map[string]any)
		if !ok {
			return config.HookRef{}, fmt.Errorf("inline hook must be a dict")
		}
		typ, _ := m["type"].(string)
		if typ == "" {
			return config.HookRef{}, fmt.Errorf("inline hook dict must specify string field %q", "type")
		}
		cfg := make(map[string]any, len(m))
		if nested, hasNested := m["config"]; hasNested {
			nestedMap, ok := nested.(map[string]any)
			if !ok {
				return config.HookRef{}, fmt.Errorf("inline hook %q config must be a dict", typ)
			}
			for k, val := range nestedMap {
				cfg[k] = val
			}
		}
		for k, val := range m {
			if k == "type" || k == "config" {
				continue
			}
			cfg[k] = val
		}
		return config.HookRef{
			Inline: &config.ModuleSpec{
				Type:   typ,
				Config: cfg,
			},
		}, nil
	default:
		return config.HookRef{}, fmt.Errorf("expected hook handle, string, or inline dict, got %s", v.Type())
	}
}

func starlarkToGo(v starlark.Value) (any, error) {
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
	case *endpointHandle:
		return x.ref.String(), nil
	case *starlark.List:
		out := make([]any, x.Len())
		for i := range x.Len() {
			elem, err := starlarkToGo(x.Index(i))
			if err != nil {
				return nil, fmt.Errorf("list[%d]: %w", i, err)
			}
			out[i] = elem
		}
		return out, nil
	case starlark.Tuple:
		out := make([]any, len(x))
		for i, item := range x {
			elem, err := starlarkToGo(item)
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
			val, err := starlarkToGo(item[1])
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

func kwargsToMap(kwargs []starlark.Tuple) (map[string]any, error) {
	if len(kwargs) == 0 {
		return nil, nil
	}
	out := make(map[string]any, len(kwargs))
	for _, kv := range kwargs {
		k := string(kv[0].(starlark.String))
		v, err := starlarkToGo(kv[1])
		if err != nil {
			return nil, fmt.Errorf("argument %q: %w", k, err)
		}
		if v != nil {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}
