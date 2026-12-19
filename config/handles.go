package config

import (
	"fmt"
	"hash/fnv"
	"math"
	"strconv"
	"strings"
	"time"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/io/wireguard"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/transform/filter"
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
func (e *endpointHandle) Type() string          { return "endpoint" }
func (e *endpointHandle) Freeze()               {}
func (e *endpointHandle) Truth() starlark.Bool  { return starlark.True }
func (e *endpointHandle) Hash() (uint32, error) { return hashString(string(e.kind) + ":" + e.String()), nil }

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

// transformHandle represents a named transformer in Starlark scripts.
type transformHandle struct {
	name string
}

var (
	_ starlark.Value      = (*transformHandle)(nil)
	_ starlark.Comparable = (*transformHandle)(nil)
)

func (t *transformHandle) String() string        { return t.name }
func (t *transformHandle) Type() string          { return "transform" }
func (t *transformHandle) Freeze()               {}
func (t *transformHandle) Truth() starlark.Bool  { return starlark.True }
func (t *transformHandle) Hash() (uint32, error) { return hashString("transform:" + t.name), nil }

func (t *transformHandle) CompareSameType(op syntax.Token, y starlark.Value, _ int) (bool, error) {
	other := y.(*transformHandle)
	eq := t.name == other.name
	switch op {
	case syntax.EQL:
		return eq, nil
	case syntax.NEQ:
		return !eq, nil
	default:
		return false, fmt.Errorf("transform does not support %s", op)
	}
}

// ruleHandle holds a compiled *filter.Rule created by rule(...).
type ruleHandle struct {
	rule *filter.Rule
}

var _ starlark.Value = (*ruleHandle)(nil)

func (r *ruleHandle) String() string        { return fmt.Sprintf("rule(%q)", r.rule.Name()) }
func (r *ruleHandle) Type() string          { return "rule" }
func (r *ruleHandle) Freeze()               {}
func (r *ruleHandle) Truth() starlark.Bool  { return starlark.True }
func (r *ruleHandle) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: rule") }

// peerHandle holds a validated wireguard.PeerConfig created by peer(...).
type peerHandle struct {
	cfg wireguard.PeerConfig
}

var _ starlark.Value = (*peerHandle)(nil)

func (p *peerHandle) String() string        { return fmt.Sprintf("peer(%q)", p.cfg.PublicKey) }
func (p *peerHandle) Type() string          { return "peer" }
func (p *peerHandle) Freeze()               {}
func (p *peerHandle) Truth() starlark.Bool  { return starlark.True }
func (p *peerHandle) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: peer") }

// routeHandle holds a compiled route entry created by route(...).
type routeHandle struct {
	route compiledRoute
}

var _ starlark.Value = (*routeHandle)(nil)

func (r *routeHandle) String() string        { return fmt.Sprintf("route(to=%s)", r.route.target.String()) }
func (r *routeHandle) Type() string          { return "route" }
func (r *routeHandle) Freeze()               {}
func (r *routeHandle) Truth() starlark.Bool  { return starlark.True }
func (r *routeHandle) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: route") }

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

func unpackDuration(name string, v starlark.Value) (time.Duration, error) {
	const maxSec = math.MaxInt64 / int64(time.Second)
	switch x := v.(type) {
	case starlark.String:
		d, err := time.ParseDuration(string(x))
		if err != nil {
			return 0, fmt.Errorf("%s: invalid duration %q: %w", name, string(x), err)
		}
		if d <= 0 {
			return 0, fmt.Errorf("%s must be positive, got %v", name, d)
		}
		return d, nil
	case starlark.Int:
		n, ok := x.Int64()
		if !ok || n <= 0 || n > maxSec {
			return 0, fmt.Errorf("%s out of range (1..%d seconds), got %s", name, maxSec, x.String())
		}
		return time.Duration(n) * time.Second, nil
	case starlark.Float:
		f := float64(x)
		if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 || f > float64(maxSec) {
			return 0, fmt.Errorf("%s: invalid duration %v", name, f)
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

func unpackInt(name string, v starlark.Value) (int, error) {
	iv, ok := v.(starlark.Int)
	if !ok {
		return 0, fmt.Errorf("%s must be an int, got %s", name, v.Type())
	}
	n, ok := iv.Int64()
	if !ok || n < math.MinInt || n > math.MaxInt {
		return 0, fmt.Errorf("%s integer overflow: %s", name, iv.String())
	}
	return int(n), nil
}

func unpackStringList(v starlark.Value) ([]string, error) {
	return unpackSequence(v, true, "string or list of strings", func(item starlark.Value) (string, error) {
		s, ok := item.(starlark.String)
		if !ok {
			return "", fmt.Errorf("expected string, got %s", item.Type())
		}
		return string(s), nil
	})
}

func unpackPortList(v starlark.Value) ([]uint16, error) {
	return unpackSequence(v, true, "port or list of ports", func(item starlark.Value) (uint16, error) {
		n, err := unpackInt("port", item)
		if err != nil {
			return 0, err
		}
		if n < 0 || n > math.MaxUint16 {
			return 0, fmt.Errorf("port %d out of range [0, 65535]", n)
		}
		return uint16(n), nil
	})
}

func unpackProtoList(v starlark.Value) ([]proto.Proto, error) {
	return unpackSequence(v, true, "protocol or list of protocols", func(item starlark.Value) (proto.Proto, error) {
		switch x := item.(type) {
		case starlark.String:
			return proto.Parse(string(x))
		case starlark.Int:
			n, err := unpackInt("proto", x)
			if err != nil {
				return 0, err
			}
			return proto.Parse(strconv.Itoa(n))
		default:
			return 0, fmt.Errorf("expected protocol name or number, got %s", item.Type())
		}
	})
}

func unpackFlowStateList(v starlark.Value) ([]flow.State, error) {
	names, err := unpackStringList(v)
	if err != nil {
		return nil, err
	}
	out := make([]flow.State, len(names))
	for i, s := range names {
		st, err := flow.ParseState(s)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w", i, err)
		}
		out[i] = st
	}
	return out, nil
}

func unpackFlowDirectionList(v starlark.Value) ([]flow.Direction, error) {
	names, err := unpackStringList(v)
	if err != nil {
		return nil, err
	}
	out := make([]flow.Direction, len(names))
	for i, s := range names {
		d, err := flow.ParseDirection(s)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w", i, err)
		}
		out[i] = d
	}
	return out, nil
}
