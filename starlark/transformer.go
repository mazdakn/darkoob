package starlark

import (
	"context"
	"fmt"
	"net/netip"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/net/packet"
)

const defaultTransformEntry = "transform"

// Transformer runs a pre-compiled, frozen Starlark script on each packet.
// It implements engine.Transformer and is safe for concurrent use by multiple
// goroutines.
type Transformer struct {
	name   string
	script *Script
}

var _ engine.Transformer = (*Transformer)(nil)

// NewTransformer compiles the configured Starlark script and returns a
// ready-to-use Transformer. Entry defaults to "transform".
func NewTransformer(opts Options) (*Transformer, error) {
	if opts.Entry == "" {
		opts.Entry = defaultTransformEntry
	}

	script, err := CompileScript(ScriptConfig{
		Name:     opts.Name,
		Code:     opts.Code,
		HasCode:  opts.HasCode,
		File:     opts.File,
		Entry:    opts.Entry,
		MaxSteps: opts.MaxSteps,
		Logger:   opts.Logger,
		Predeclared: starlark.StringDict{
			"CONTINUE": decision{label: "Continue", allow: true},
			"DROP":     decision{label: "Drop", allow: false},
		},
	})
	if err != nil {
		return nil, err
	}

	return &Transformer{
		name:   script.Name(),
		script: script,
	}, nil
}

// Name returns the transformer's module name.
func (t *Transformer) Name() string {
	return t.name
}

// Process executes the Starlark script directly against pkt and translates its
// return value into an engine.Action.
func (t *Transformer) Process(ctx context.Context, pkt *packet.Packet) (*packet.Packet, engine.Action, error) {
	if pkt == nil {
		return nil, engine.Drop, fmt.Errorf("starlark %q: nil packet", t.name)
	}

	proxy := &packetProxy{pkt: pkt}
	ret, err := t.script.Call(ctx, proxy)
	if err != nil {
		return nil, engine.Drop, err
	}

	cont, err := evalDecision(t.name, ret, "CONTINUE, DROP, bool, or None")
	if err != nil {
		return nil, engine.Drop, err
	}
	if !cont {
		return nil, engine.Drop, nil
	}
	return pkt, engine.Continue, nil
}

// packetProxy exposes *packet.Packet directly to Starlark scripts.
type packetProxy struct {
	pkt    *packet.Packet
	frozen bool
}

var (
	_ starlark.Value       = (*packetProxy)(nil)
	_ starlark.HasAttrs    = (*packetProxy)(nil)
	_ starlark.HasSetField = (*packetProxy)(nil)
)

func (p *packetProxy) String() string        { return fmt.Sprintf("packet(%s)", p.pkt.String()) }
func (p *packetProxy) Type() string          { return "packet" }
func (p *packetProxy) Freeze()               { p.frozen = true }
func (p *packetProxy) Truth() starlark.Bool  { return starlark.True }
func (p *packetProxy) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: packet") }

func (p *packetProxy) AttrNames() []string {
	return []string{
		"del_meta", "dst", "dst_ip", "dst_port", "egress_iface", "flow",
		"get_meta", "icmp", "ingress_iface", "ip", "meta", "name", "payload",
		"proto", "set_meta", "size", "src", "src_ip", "src_port", "tcp",
	}
}

func (p *packetProxy) Attr(name string) (starlark.Value, error) {
	if v, ok := tupleAttr(name, p.pkt.Proto, p.pkt.Src, p.pkt.Dst); ok {
		return v, nil
	}
	switch name {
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
	case "meta":
		return frozenDict(p.pkt.Meta), nil
	case "get_meta":
		return metaGetBuiltin("packet.get_meta", p.pkt.GetMeta), nil
	case "set_meta":
		return metaSetBuiltin("packet.set_meta", "packet", func() bool { return p.frozen }, p.pkt.SetMeta), nil
	case "del_meta":
		return metaDelBuiltin("packet.del_meta", "packet", func() bool { return p.frozen }, p.pkt.DelMeta), nil
	case "ip":
		if p.pkt.IP == nil {
			return starlark.None, nil
		}
		return &ipHeaderView{hdr: p.pkt.IP}, nil
	case "tcp":
		if p.pkt.TCP == nil {
			return starlark.None, nil
		}
		return &tcpHeaderView{hdr: p.pkt.TCP}, nil
	case "icmp":
		if p.pkt.ICMP == nil {
			return starlark.None, nil
		}
		return &icmpHeaderView{hdr: p.pkt.ICMP}, nil
	case "flow":
		if p.pkt.Flow == nil {
			return starlark.None, nil
		}
		dir := p.pkt.Direction
		return &flowView{
			flow:      p.pkt.Flow,
			direction: &dir,
			writable:  true,
			isFrozen:  func() bool { return p.frozen },
		}, nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("packet has no attribute %q", name))
	}
}

func (p *packetProxy) SetField(name string, val starlark.Value) error {
	if p.frozen {
		return fmt.Errorf("cannot modify frozen packet")
	}

	switch name {
	case "src":
		if err := setAddrPort(&p.pkt.Src, name, val); err != nil {
			return err
		}
		p.pkt.InvalidateCaptureRaw()
	case "src_ip":
		if err := setIP(&p.pkt.Src, name, val); err != nil {
			return err
		}
		p.pkt.InvalidateCaptureRaw()
	case "src_port":
		if err := setPort(&p.pkt.Src, name, val); err != nil {
			return err
		}
		p.pkt.InvalidateCaptureRaw()
	case "dst":
		if err := setAddrPort(&p.pkt.Dst, name, val); err != nil {
			return err
		}
		p.pkt.InvalidateCaptureRaw()
	case "dst_ip":
		if err := setIP(&p.pkt.Dst, name, val); err != nil {
			return err
		}
		p.pkt.InvalidateCaptureRaw()
	case "dst_port":
		if err := setPort(&p.pkt.Dst, name, val); err != nil {
			return err
		}
		p.pkt.InvalidateCaptureRaw()
	case "proto":
		pr, err := UnpackProto("packet."+name, val)
		if err != nil {
			return err
		}
		p.pkt.Proto = pr
		p.pkt.InvalidateCaptureRaw()
	case "payload":
		raw, err := toBytes(name, val)
		if err != nil {
			return err
		}
		p.pkt.SetPayload(raw)
	case "size":
		n, err := UnpackUint32("packet."+name, val)
		if err != nil {
			return err
		}
		p.pkt.Size = n
	case "ingress_iface":
		s, err := toString(name, val)
		if err != nil {
			return err
		}
		p.pkt.IngressIface = s
	case "egress_iface":
		s, err := toString(name, val)
		if err != nil {
			return err
		}
		p.pkt.EgressIface = s
	case "name":
		s, err := toString(name, val)
		if err != nil {
			return err
		}
		p.pkt.Name = s
	default:
		return fmt.Errorf("packet attribute %q is not writable", name)
	}
	return nil
}

func toString(field string, val starlark.Value) (string, error) {
	s, ok := val.(starlark.String)
	if !ok {
		return "", fmt.Errorf("packet.%s: expected string, got %s", field, val.Type())
	}
	return string(s), nil
}

func toBytes(field string, val starlark.Value) ([]byte, error) {
	switch v := val.(type) {
	case starlark.NoneType:
		return nil, nil
	case starlark.String:
		if len(v) == 0 {
			return nil, nil
		}
		return []byte(v), nil
	default:
		return nil, fmt.Errorf("packet.%s: expected string, got %s", field, val.Type())
	}
}

func setAddrPort(dst *netip.AddrPort, field string, val starlark.Value) error {
	s, err := toString(field, val)
	if err != nil {
		return err
	}
	if s == "" {
		*dst = netip.AddrPort{}
		return nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return fmt.Errorf("packet.%s: invalid address:port %q: %w", field, s, err)
	}
	*dst = ap
	return nil
}

func setIP(dst *netip.AddrPort, field string, val starlark.Value) error {
	s, err := toString(field, val)
	if err != nil {
		return err
	}
	if s == "" {
		*dst = netip.AddrPortFrom(netip.Addr{}, dst.Port())
		return nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return fmt.Errorf("packet.%s: invalid IP %q: %w", field, s, err)
	}
	*dst = netip.AddrPortFrom(ip, dst.Port())
	return nil
}

func setPort(dst *netip.AddrPort, field string, val starlark.Value) error {
	port, err := UnpackUint16("packet."+field, val)
	if err != nil {
		return err
	}
	*dst = netip.AddrPortFrom(dst.Addr(), port)
	return nil
}
