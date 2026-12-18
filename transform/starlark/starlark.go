// Package starlark provides a module.Transformer that executes a pre-compiled,
// sandboxed Starlark function directly against each *packet.Packet (and its
// attached *flow.Flow, if any).
package starlark

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"net/netip"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/internal/conv"
	"github.com/mazdakn/darkoob/internal/starutil"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

const defaultEntry = "transform"

// Option configures a Starlark Transformer.
type Option func(*options) error

type options struct {
	name     string
	code     string
	hasCode  bool
	file     string
	entry    string
	maxSteps uint64
	logger   *slog.Logger
}

// WithName sets the transformer's module name.
func WithName(name string) Option {
	return func(o *options) error {
		if name == "" {
			return fmt.Errorf("starlark transform name must not be empty")
		}
		o.name = name
		return nil
	}
}

// WithCode supplies inline Starlark source code defining the entry function.
func WithCode(code string) Option {
	return func(o *options) error {
		o.code = code
		o.hasCode = true
		return nil
	}
}

// WithFile loads Starlark source code from path.
func WithFile(path string) Option {
	return func(o *options) error {
		if path == "" {
			return fmt.Errorf("starlark transform file path must not be empty")
		}
		o.file = path
		return nil
	}
}

// WithEntry sets the Starlark function name called for each packet.
// Defaults to "transform".
func WithEntry(fnName string) Option {
	return func(o *options) error {
		if fnName == "" {
			return fmt.Errorf("starlark transform entry function name must not be empty")
		}
		o.entry = fnName
		return nil
	}
}

// WithMaxSteps sets the per-packet Starlark execution step budget.
// Defaults to 100,000. Must be in [1, 10_000_000].
func WithMaxSteps(steps uint64) Option {
	return func(o *options) error {
		if steps == 0 || steps > starutil.MaxAllowedSteps {
			return fmt.Errorf("starlark transform max_steps must be in [1, %d], got %d", starutil.MaxAllowedSteps, steps)
		}
		o.maxSteps = steps
		return nil
	}
}

// WithLogger sets the structured logger used for Starlark print(...) calls.
func WithLogger(logger *slog.Logger) Option {
	return func(o *options) error {
		if logger != nil {
			o.logger = logger
		}
		return nil
	}
}

type actionValue module.Action

var _ starlark.Value = actionValue(0)

func (a actionValue) String() string        { return module.Action(a).String() }
func (a actionValue) Type() string          { return "transform_action" }
func (a actionValue) Freeze()               {}
func (a actionValue) Truth() starlark.Bool  { return starlark.Bool(module.Action(a) == module.Continue) }
func (a actionValue) Hash() (uint32, error) { return uint32(a) + 1, nil }

// Transformer runs a pre-compiled, frozen Starlark script on each packet.
// It is safe for concurrent use by multiple goroutines.
type Transformer struct {
	name   string
	script *starutil.Script
}

var _ module.Transformer = (*Transformer)(nil)

// New compiles the configured Starlark script and returns a ready-to-use
// Transformer.
func New(opts ...Option) (*Transformer, error) {
	o := options{
		name:     "starlark",
		entry:    defaultEntry,
		maxSteps: starutil.DefaultMaxSteps,
		logger:   slog.Default(),
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("starlark transform option must not be nil")
		}
		if err := opt(&o); err != nil {
			return nil, err
		}
	}

	script, err := starutil.CompileScript(starutil.ScriptConfig{
		Name:     o.name,
		Code:     o.code,
		HasCode:  o.hasCode,
		File:     o.file,
		Entry:    o.entry,
		MaxSteps: o.maxSteps,
		Logger:   o.logger,
		Predeclared: starlark.StringDict{
			"CONTINUE": actionValue(module.Continue),
			"ALLOW":    actionValue(module.Continue),
			"DROP":     actionValue(module.Drop),
			"DENY":     actionValue(module.Drop),
		},
	})
	if err != nil {
		return nil, err
	}

	return &Transformer{
		name:   o.name,
		script: script,
	}, nil
}

// Name returns the transformer's module name.
func (t *Transformer) Name() string {
	return t.name
}

// Process executes the Starlark script directly against pkt and translates its
// return value into a module.Action.
func (t *Transformer) Process(ctx context.Context, pkt *packet.Packet) (*packet.Packet, module.Action, error) {
	if pkt == nil {
		return nil, module.Drop, fmt.Errorf("starlark %q: nil packet", t.name)
	}

	proxy := &packetProxy{pkt: pkt}
	ret, err := t.script.Call(ctx, proxy)
	if err != nil {
		return nil, module.Drop, err
	}

	switch v := ret.(type) {
	case actionValue:
		if module.Action(v) == module.Drop {
			return nil, module.Drop, nil
		}
		return pkt, module.Continue, nil
	case starlark.NoneType:
		return pkt, module.Continue, nil
	case starlark.Bool:
		if !bool(v) {
			return nil, module.Drop, nil
		}
		return pkt, module.Continue, nil
	default:
		return nil, module.Drop, fmt.Errorf("starlark %q: invalid return type %s (expected CONTINUE, DROP, bool, or None)", t.name, ret.Type())
	}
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
		"get_meta", "ingress_iface", "meta", "name", "payload", "proto",
		"set_meta", "size", "src", "src_ip", "src_port",
	}
}

func (p *packetProxy) Attr(name string) (starlark.Value, error) {
	switch name {
	case "src":
		return starlark.String(addrPortString(p.pkt.Src)), nil
	case "src_ip":
		return starlark.String(addrString(p.pkt.Src.Addr())), nil
	case "src_port":
		return starlark.MakeInt(int(p.pkt.Src.Port())), nil
	case "dst":
		return starlark.String(addrPortString(p.pkt.Dst)), nil
	case "dst_ip":
		return starlark.String(addrString(p.pkt.Dst.Addr())), nil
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
	case "meta":
		return starutil.FrozenDict(p.pkt.Meta), nil
	case "get_meta":
		return starlark.NewBuiltin("packet.get_meta", p.methodGetMeta), nil
	case "set_meta":
		return starlark.NewBuiltin("packet.set_meta", p.methodSetMeta), nil
	case "del_meta":
		return starlark.NewBuiltin("packet.del_meta", p.methodDelMeta), nil
	case "flow":
		if p.pkt.Flow == nil {
			return starlark.None, nil
		}
		return &packetFlowProxy{parent: p}, nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("packet has no attribute %q", name))
	}
}

func (p *packetProxy) SetField(name string, val starlark.Value) error {
	if p.frozen {
		return fmt.Errorf("cannot modify frozen packet")
	}
	goVal, err := starutil.ToGo(val, nil)
	if err != nil {
		return fmt.Errorf("packet.%s: %w", name, err)
	}

	switch name {
	case "src":
		if err := setAddrPort(&p.pkt.Src, name, goVal); err != nil {
			return err
		}
		p.pkt.InvalidateCaptureRaw()
	case "src_ip":
		if err := setIP(&p.pkt.Src, name, goVal); err != nil {
			return err
		}
		p.pkt.InvalidateCaptureRaw()
	case "src_port":
		if err := setPort(&p.pkt.Src, name, goVal); err != nil {
			return err
		}
		p.pkt.InvalidateCaptureRaw()
	case "dst":
		if err := setAddrPort(&p.pkt.Dst, name, goVal); err != nil {
			return err
		}
		p.pkt.InvalidateCaptureRaw()
	case "dst_ip":
		if err := setIP(&p.pkt.Dst, name, goVal); err != nil {
			return err
		}
		p.pkt.InvalidateCaptureRaw()
	case "dst_port":
		if err := setPort(&p.pkt.Dst, name, goVal); err != nil {
			return err
		}
		p.pkt.InvalidateCaptureRaw()
	case "proto":
		pr, err := parseProto(name, goVal)
		if err != nil {
			return err
		}
		p.pkt.Proto = pr
		p.pkt.InvalidateCaptureRaw()
	case "payload":
		raw, err := toBytes(name, goVal)
		if err != nil {
			return err
		}
		p.pkt.SetPayload(raw)
	case "size":
		n, err := conv.ToUint32(goVal)
		if err != nil {
			return fmt.Errorf("packet.%s: %w", name, err)
		}
		p.pkt.Size = n
	case "ingress_iface":
		s, err := toString(name, goVal)
		if err != nil {
			return err
		}
		p.pkt.IngressIface = s
	case "egress_iface":
		s, err := toString(name, goVal)
		if err != nil {
			return err
		}
		p.pkt.EgressIface = s
	case "name":
		s, err := toString(name, goVal)
		if err != nil {
			return err
		}
		p.pkt.Name = s
	default:
		return fmt.Errorf("packet attribute %q is not writable", name)
	}
	return nil
}

func (p *packetProxy) methodGetMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var key string
	var defVal starlark.Value = starlark.None
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "default?", &defVal); err != nil {
		return nil, err
	}
	v, ok := p.pkt.GetMeta(key)
	if !ok {
		return defVal, nil
	}
	return starutil.FromGo(v), nil
}

func (p *packetProxy) methodSetMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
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
	goVal, err := starutil.ToGo(val, nil)
	if err != nil {
		return nil, fmt.Errorf("set_meta(%q): %w", key, err)
	}
	p.pkt.SetMeta(key, goVal)
	return starlark.None, nil
}

func (p *packetProxy) methodDelMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if p.frozen {
		return nil, fmt.Errorf("cannot modify frozen packet")
	}
	var key string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key); err != nil {
		return nil, err
	}
	if p.pkt.Meta != nil {
		delete(p.pkt.Meta, key)
	}
	return starlark.None, nil
}

// packetFlowProxy exposes pkt.Flow directly to Starlark scripts.
type packetFlowProxy struct {
	parent *packetProxy
}

var (
	_ starlark.Value    = (*packetFlowProxy)(nil)
	_ starlark.HasAttrs = (*packetFlowProxy)(nil)
)

func (f *packetFlowProxy) String() string {
	fl := f.parent.pkt.Flow
	return fmt.Sprintf("flow(id=%d, state=%q, direction=%q)", fl.ID(), fl.State(), f.parent.pkt.Direction)
}
func (f *packetFlowProxy) Type() string          { return "flow" }
func (f *packetFlowProxy) Freeze()               {}
func (f *packetFlowProxy) Truth() starlark.Bool  { return starlark.True }
func (f *packetFlowProxy) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: flow") }

func (f *packetFlowProxy) AttrNames() []string {
	return []string{
		"del_meta", "direction", "fwd_bytes", "fwd_packets", "get_meta",
		"id", "meta", "rev_bytes", "rev_packets", "set_meta", "state",
	}
}

func (f *packetFlowProxy) Attr(name string) (starlark.Value, error) {
	fl := f.parent.pkt.Flow
	switch name {
	case "id":
		return starlark.MakeUint64(uint64(fl.ID())), nil
	case "state":
		return starlark.String(fl.State().String()), nil
	case "direction":
		return starlark.String(f.parent.pkt.Direction.String()), nil
	case "fwd_packets":
		return starlark.MakeUint64(fl.FwdPackets()), nil
	case "fwd_bytes":
		return starlark.MakeUint64(fl.FwdBytes()), nil
	case "rev_packets":
		return starlark.MakeUint64(fl.RevPackets()), nil
	case "rev_bytes":
		return starlark.MakeUint64(fl.RevBytes()), nil
	case "meta":
		return starutil.FrozenDict(fl.Meta()), nil
	case "get_meta":
		return starlark.NewBuiltin("flow.get_meta", f.methodGetMeta), nil
	case "set_meta":
		return starlark.NewBuiltin("flow.set_meta", f.methodSetMeta), nil
	case "del_meta":
		return starlark.NewBuiltin("flow.del_meta", f.methodDelMeta), nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("flow has no attribute %q", name))
	}
}

func (f *packetFlowProxy) methodGetMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var key string
	var defVal starlark.Value = starlark.None
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "default?", &defVal); err != nil {
		return nil, err
	}
	v, ok := f.parent.pkt.Flow.GetMeta(key)
	if !ok {
		return defVal, nil
	}
	return starutil.FromGo(v), nil
}

func (f *packetFlowProxy) methodSetMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if f.parent.frozen {
		return nil, fmt.Errorf("cannot modify frozen packet")
	}
	var key string
	var val starlark.Value
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "value", &val); err != nil {
		return nil, err
	}
	if key == "" {
		return nil, fmt.Errorf("flow meta key must not be empty")
	}
	goVal, err := starutil.ToGo(val, nil)
	if err != nil {
		return nil, fmt.Errorf("flow.set_meta(%q): %w", key, err)
	}
	f.parent.pkt.Flow.SetMeta(key, goVal)
	return starlark.None, nil
}

func (f *packetFlowProxy) methodDelMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if f.parent.frozen {
		return nil, fmt.Errorf("cannot modify frozen packet")
	}
	var key string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key); err != nil {
		return nil, err
	}
	f.parent.pkt.Flow.DelMeta(key)
	return starlark.None, nil
}

func addrPortString(ap netip.AddrPort) string {
	if !ap.IsValid() {
		return ""
	}
	return ap.String()
}

func addrString(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	return addr.String()
}

func toString(field string, val any) (string, error) {
	s, ok := val.(string)
	if !ok {
		return "", fmt.Errorf("packet.%s: expected string, got %T", field, val)
	}
	return s, nil
}

func toBytes(field string, val any) ([]byte, error) {
	switch v := val.(type) {
	case nil:
		return nil, nil
	case string:
		if len(v) == 0 {
			return nil, nil
		}
		return []byte(v), nil
	default:
		return nil, fmt.Errorf("packet.%s: expected string, got %T", field, val)
	}
}

func setAddrPort(dst *netip.AddrPort, field string, val any) error {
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

func setIP(dst *netip.AddrPort, field string, val any) error {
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

func setPort(dst *netip.AddrPort, field string, val any) error {
	port, err := conv.ToUint16(val)
	if err != nil {
		return fmt.Errorf("packet.%s: %w", field, err)
	}
	*dst = netip.AddrPortFrom(dst.Addr(), port)
	return nil
}

func parseProto(field string, val any) (proto.Proto, error) {
	if s, ok := val.(string); ok {
		pr, err := proto.Parse(s)
		if err != nil {
			return 0, fmt.Errorf("packet.%s: %w", field, err)
		}
		return pr, nil
	}
	n, err := conv.ToInt64(val)
	if err != nil {
		return 0, fmt.Errorf("packet.%s: %w", field, err)
	}
	if n < 0 || n > math.MaxUint8 {
		return 0, fmt.Errorf("packet.%s: value %d out of range [0, 255]", field, n)
	}
	return proto.Proto(n), nil
}
