// Package starlark provides a Starlark frontend that evaluates sandboxed
// pipeline scripts into darkoob's format-agnostic *config.Spec Graph IR.
package starlark

import (
	"fmt"
	"hash/fnv"
	"strings"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"

	"github.com/mazdakn/darkoob/config"
	"github.com/mazdakn/darkoob/internal/starutil"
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
	_ starlark.Value      = (*endpointHandle)(nil)
	_ starlark.HasAttrs   = (*endpointHandle)(nil)
	_ starlark.Comparable = (*endpointHandle)(nil)
)

func (e *endpointHandle) String() string        { return e.ref.String() }
func (e *endpointHandle) Type() string          { return "endpoint" }
func (e *endpointHandle) Freeze()               {}
func (e *endpointHandle) Truth() starlark.Bool  { return starlark.True }
func (e *endpointHandle) Hash() (uint32, error) { return hashString(string(e.kind) + ":" + e.ref.String()), nil }

func (e *endpointHandle) CompareSameType(op syntax.Token, y starlark.Value, _ int) (bool, error) {
	other := y.(*endpointHandle)
	eq := e.kind == other.kind && e.ref == other.ref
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
	if e.kind != kindIO {
		return []string{"name"}
	}
	if e.ref.Port == "" {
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
	return &endpointHandle{
		ref:  config.EndpointRef{Module: e.ref.Module, Port: portName},
		kind: kindIO,
	}, nil
}

// moduleRefHandle is a first-class Starlark value representing either a named
// module reference or an inline module specification (transform or hook).
type moduleRefHandle struct {
	kind string
	ref  config.ModuleRef
}

var (
	_ starlark.Value      = (*moduleRefHandle)(nil)
	_ starlark.Comparable = (*moduleRefHandle)(nil)
)

func (m *moduleRefHandle) String() string {
	if m.ref.Inline != nil {
		return fmt.Sprintf("inline_%s(%s)", m.kind, m.ref.Inline.Type)
	}
	return m.ref.Ref
}
func (m *moduleRefHandle) Type() string         { return m.kind }
func (m *moduleRefHandle) Freeze()              {}
func (m *moduleRefHandle) Truth() starlark.Bool { return starlark.True }
func (m *moduleRefHandle) Hash() (uint32, error) {
	if m.ref.Inline != nil {
		return 0, fmt.Errorf("unhashable type: inline %s", m.kind)
	}
	return hashString(m.kind + ":" + m.ref.Ref), nil
}

func (m *moduleRefHandle) CompareSameType(op syntax.Token, y starlark.Value, _ int) (bool, error) {
	other := y.(*moduleRefHandle)
	var eq bool
	if m.ref.Inline == nil && other.ref.Inline == nil {
		eq = m.kind == other.kind && m.ref.Ref == other.ref.Ref
	} else {
		eq = m == other
	}
	switch op {
	case syntax.EQL:
		return eq, nil
	case syntax.NEQ:
		return !eq, nil
	default:
		return false, fmt.Errorf("%s does not support %s", m.kind, op)
	}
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

func dictToInlineModuleSpec(d *starlark.Dict, kind string) (*config.ModuleSpec, error) {
	goVal, err := starlarkToGo(d)
	if err != nil {
		return nil, err
	}
	m, ok := goVal.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("inline %s must be a dict", kind)
	}
	typ, _ := m["type"].(string)
	if typ == "" {
		return nil, fmt.Errorf("inline %s dict must specify string field %q", kind, "type")
	}
	cfg := make(map[string]any, len(m))
	if nested, hasNested := m["config"]; hasNested {
		nestedMap, ok := nested.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("inline %s %q config must be a dict", kind, typ)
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
	return &config.ModuleSpec{
		Type:   typ,
		Config: cfg,
	}, nil
}

func toModuleRef(v starlark.Value, kind string) (config.ModuleRef, error) {
	switch x := v.(type) {
	case *moduleRefHandle:
		if x.kind != kind {
			return config.ModuleRef{}, fmt.Errorf("expected %s handle, string, or inline dict, got %s", kind, v.Type())
		}
		return x.ref, nil
	case starlark.String:
		if string(x) == "" {
			return config.ModuleRef{}, fmt.Errorf("%s name must not be empty", kind)
		}
		return config.ModuleRef{Ref: string(x)}, nil
	case *starlark.Dict:
		spec, err := dictToInlineModuleSpec(x, kind)
		if err != nil {
			return config.ModuleRef{}, err
		}
		return config.ModuleRef{Inline: spec}, nil
	default:
		return config.ModuleRef{}, fmt.Errorf("expected %s handle, string, or inline dict, got %s", kind, v.Type())
	}
}

func starlarkToGo(v starlark.Value) (any, error) {
	return starutil.ToGo(v, func(val starlark.Value) (any, bool) {
		if ep, ok := val.(*endpointHandle); ok {
			return ep.ref.String(), true
		}
		return nil, false
	})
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
