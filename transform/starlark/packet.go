// Package starlark provides a module.Transformer that runs a pre-compiled,
// sandboxed Starlark function to inspect, mutate, or drop packets.
package starlark

import (
	"fmt"
	"math"
	"net/netip"
	"slices"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

// starlarkPacket exposes a mutable *packet.Packet to a Starlark script during
// a single Transformer.Process invocation.
type starlarkPacket struct {
	pkt    *packet.Packet
	frozen bool
}

var (
	_ starlark.Value       = (*starlarkPacket)(nil)
	_ starlark.HasAttrs    = (*starlarkPacket)(nil)
	_ starlark.HasSetField = (*starlarkPacket)(nil)
)

func (p *starlarkPacket) String() string        { return p.pkt.String() }
func (p *starlarkPacket) Type() string          { return "packet" }
func (p *starlarkPacket) Freeze()               { p.frozen = true }
func (p *starlarkPacket) Truth() starlark.Bool  { return starlark.True }
func (p *starlarkPacket) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: packet") }

func (p *starlarkPacket) AttrNames() []string {
	return []string{
		"del_meta",
		"dst",
		"dst_ip",
		"dst_port",
		"egress_iface",
		"get_meta",
		"ingress_iface",
		"name",
		"payload",
		"proto",
		"set_meta",
		"size",
		"src",
		"src_ip",
		"src_port",
		"swap_endpoints",
	}
}

func (p *starlarkPacket) Attr(name string) (starlark.Value, error) {
	switch name {
	case "src":
		if !p.pkt.Src.IsValid() {
			return starlark.String(""), nil
		}
		return starlark.String(p.pkt.Src.String()), nil
	case "src_ip":
		if !p.pkt.Src.Addr().IsValid() {
			return starlark.String(""), nil
		}
		return starlark.String(p.pkt.Src.Addr().String()), nil
	case "src_port":
		return starlark.MakeInt(int(p.pkt.Src.Port())), nil
	case "dst":
		if !p.pkt.Dst.IsValid() {
			return starlark.String(""), nil
		}
		return starlark.String(p.pkt.Dst.String()), nil
	case "dst_ip":
		if !p.pkt.Dst.Addr().IsValid() {
			return starlark.String(""), nil
		}
		return starlark.String(p.pkt.Dst.Addr().String()), nil
	case "dst_port":
		return starlark.MakeInt(int(p.pkt.Dst.Port())), nil
	case "proto":
		return starlark.String(p.pkt.Proto.String()), nil
	case "payload":
		return starlark.String(p.pkt.Payload), nil
	case "size":
		return starlark.MakeUint64(uint64(p.pkt.Size)), nil
	case "ingress_iface":
		return starlark.String(p.pkt.IngressIface), nil
	case "egress_iface":
		return starlark.String(p.pkt.EgressIface), nil
	case "name":
		return starlark.String(p.pkt.Name), nil
	case "get_meta":
		return starlark.NewBuiltin("packet.get_meta", p.methodGetMeta), nil
	case "set_meta":
		return starlark.NewBuiltin("packet.set_meta", p.methodSetMeta), nil
	case "del_meta":
		return starlark.NewBuiltin("packet.del_meta", p.methodDelMeta), nil
	case "swap_endpoints":
		return starlark.NewBuiltin("packet.swap_endpoints", p.methodSwapEndpoints), nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("packet has no attribute %q", name))
	}
}

func (p *starlarkPacket) SetField(name string, val starlark.Value) error {
	if p.frozen {
		return fmt.Errorf("cannot modify frozen packet")
	}

	switch name {
	case "src":
		s, err := requireString(name, val)
		if err != nil {
			return err
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return fmt.Errorf("packet.src: invalid address:port %q: %w", s, err)
		}
		p.pkt.Src = ap
		return nil

	case "src_ip":
		s, err := requireString(name, val)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return fmt.Errorf("packet.src_ip: invalid IP %q: %w", s, err)
		}
		p.pkt.Src = netip.AddrPortFrom(ip, p.pkt.Src.Port())
		return nil

	case "src_port":
		port, err := requirePort(name, val)
		if err != nil {
			return err
		}
		p.pkt.Src = netip.AddrPortFrom(p.pkt.Src.Addr(), port)
		return nil

	case "dst":
		s, err := requireString(name, val)
		if err != nil {
			return err
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return fmt.Errorf("packet.dst: invalid address:port %q: %w", s, err)
		}
		p.pkt.Dst = ap
		return nil

	case "dst_ip":
		s, err := requireString(name, val)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return fmt.Errorf("packet.dst_ip: invalid IP %q: %w", s, err)
		}
		p.pkt.Dst = netip.AddrPortFrom(ip, p.pkt.Dst.Port())
		return nil

	case "dst_port":
		port, err := requirePort(name, val)
		if err != nil {
			return err
		}
		p.pkt.Dst = netip.AddrPortFrom(p.pkt.Dst.Addr(), port)
		return nil

	case "proto":
		switch v := val.(type) {
		case starlark.String:
			pr, err := proto.Parse(string(v))
			if err != nil {
				return fmt.Errorf("packet.proto: %w", err)
			}
			p.pkt.Proto = pr
			return nil
		case starlark.Int:
			n, ok := v.Int64()
			if !ok || n < 0 || n > math.MaxUint8 {
				return fmt.Errorf("packet.proto: %s out of range [0, 255]", v.String())
			}
			p.pkt.Proto = proto.Proto(n)
			return nil
		default:
			return fmt.Errorf("packet.proto: expected string or int, got %s", val.Type())
		}

	case "payload":
		s, err := requireString(name, val)
		if err != nil {
			return err
		}
		oldLen := len(p.pkt.Payload)
		newPayload := []byte(s)
		p.pkt.Payload = newPayload
		if p.pkt.Size == 0 {
			p.pkt.Size = uint32(len(newPayload))
		} else {
			adjusted := int64(p.pkt.Size) + int64(len(newPayload)-oldLen)
			if adjusted < int64(len(newPayload)) {
				adjusted = int64(len(newPayload))
			}
			if adjusted > math.MaxUint32 {
				adjusted = math.MaxUint32
			}
			p.pkt.Size = uint32(adjusted)
		}
		return nil

	case "size":
		n, err := requireUint32(name, val)
		if err != nil {
			return err
		}
		p.pkt.Size = n
		return nil

	case "ingress_iface":
		s, err := requireString(name, val)
		if err != nil {
			return err
		}
		p.pkt.IngressIface = s
		return nil

	case "egress_iface":
		s, err := requireString(name, val)
		if err != nil {
			return err
		}
		p.pkt.EgressIface = s
		return nil

	case "name":
		s, err := requireString(name, val)
		if err != nil {
			return err
		}
		p.pkt.Name = s
		return nil

	default:
		return starlark.NoSuchAttrError(fmt.Sprintf("packet has no writable field %q", name))
	}
}

func (p *starlarkPacket) methodGetMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var key string
	var defVal starlark.Value = starlark.None
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "default?", &defVal); err != nil {
		return nil, err
	}
	v, ok := p.pkt.GetMeta(key)
	if !ok {
		return defVal, nil
	}
	return goToStarlark(v), nil
}

func (p *starlarkPacket) methodSetMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if p.frozen {
		return nil, fmt.Errorf("cannot modify frozen packet")
	}
	var key string
	var val starlark.Value
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "value", &val); err != nil {
		return nil, err
	}
	if key == "" {
		return nil, fmt.Errorf("meta key must not be empty")
	}
	goVal, err := starlarkToGo(val)
	if err != nil {
		return nil, fmt.Errorf("set_meta(%q): %w", key, err)
	}
	p.pkt.SetMeta(key, goVal)
	return starlark.None, nil
}

func (p *starlarkPacket) methodDelMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if p.frozen {
		return nil, fmt.Errorf("cannot modify frozen packet")
	}
	var key string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key); err != nil {
		return nil, err
	}
	delete(p.pkt.Meta, key)
	return starlark.None, nil
}

func (p *starlarkPacket) methodSwapEndpoints(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if p.frozen {
		return nil, fmt.Errorf("cannot modify frozen packet")
	}
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs); err != nil {
		return nil, err
	}
	p.pkt.Src, p.pkt.Dst = p.pkt.Dst, p.pkt.Src
	p.pkt.IngressIface, p.pkt.EgressIface = p.pkt.EgressIface, p.pkt.IngressIface
	return starlark.None, nil
}

func requireString(field string, v starlark.Value) (string, error) {
	s, ok := v.(starlark.String)
	if !ok {
		return "", fmt.Errorf("packet.%s: expected string, got %s", field, v.Type())
	}
	return string(s), nil
}

func requirePort(field string, v starlark.Value) (uint16, error) {
	i, ok := v.(starlark.Int)
	if !ok {
		return 0, fmt.Errorf("packet.%s: expected int, got %s", field, v.Type())
	}
	n, ok := i.Int64()
	if !ok || n < 0 || n > math.MaxUint16 {
		return 0, fmt.Errorf("packet.%s: port %s out of range [0, 65535]", field, i.String())
	}
	return uint16(n), nil
}

func requireUint32(field string, v starlark.Value) (uint32, error) {
	i, ok := v.(starlark.Int)
	if !ok {
		return 0, fmt.Errorf("packet.%s: expected int, got %s", field, v.Type())
	}
	n, ok := i.Int64()
	if !ok || n < 0 || n > math.MaxUint32 {
		return 0, fmt.Errorf("packet.%s: value %s out of uint32 range", field, i.String())
	}
	return uint32(n), nil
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
	case *starlark.List:
		out := make([]any, x.Len())
		for i := range x.Len() {
			elem, err := starlarkToGo(x.Index(i))
			if err != nil {
				return nil, err
			}
			out[i] = elem
		}
		return out, nil
	case starlark.Tuple:
		out := make([]any, len(x))
		for i, item := range x {
			elem, err := starlarkToGo(item)
			if err != nil {
				return nil, err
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
				return nil, err
			}
			out[string(k)] = val
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported metadata value type %s", v.Type())
	}
}

func goToStarlark(v any) starlark.Value {
	switch x := v.(type) {
	case nil:
		return starlark.None
	case bool:
		return starlark.Bool(x)
	case int:
		return starlark.MakeInt(x)
	case int64:
		return starlark.MakeInt64(x)
	case uint64:
		return starlark.MakeUint64(x)
	case float64:
		return starlark.Float(x)
	case string:
		return starlark.String(x)
	case []byte:
		return starlark.String(x)
	case []any:
		elems := make([]starlark.Value, len(x))
		for i, item := range x {
			elems[i] = goToStarlark(item)
		}
		return starlark.NewList(elems)
	case []string:
		elems := make([]starlark.Value, len(x))
		for i, item := range x {
			elems[i] = starlark.String(item)
		}
		return starlark.NewList(elems)
	case map[string]any:
		d := starlark.NewDict(len(x))
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			_ = d.SetKey(starlark.String(k), goToStarlark(x[k]))
		}
		return d
	default:
		return starlark.String(fmt.Sprint(x))
	}
}
