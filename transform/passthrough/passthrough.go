// Package passthrough provides a no-op module.Transformer that connects input
// to output unchanged while optionally running generic hooks (Starlark or Go
// functions) on every packet.
package passthrough

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"net/netip"
	"sync"

	"github.com/mazdakn/darkoob/hook"
	"github.com/mazdakn/darkoob/internal/conv"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

// EventPacket is invoked for every packet processed by a passthrough
// Transformer.
//
// Context fields provided:
//   - src (string): source "ip:port" (empty if unset)
//   - src_ip (string): source IP (empty if unset)
//   - src_port (int): source port
//   - dst (string): destination "ip:port" (empty if unset)
//   - dst_ip (string): destination IP (empty if unset)
//   - dst_port (int): destination port
//   - proto (string): protocol name (e.g. "udp", "tcp")
//   - payload ([]byte): packet payload bytes
//   - size (int): packet size
//   - ingress_iface (string): ingress interface name
//   - egress_iface (string): egress interface name
//   - name (string): packet name
//
// Packet Meta is seeded into the event before hooks run and synced back on
// Allow. Any packet field modified via Context.SetField is validated and
// applied back onto the packet in write order. Returning hook.Deny drops the
// packet.
const EventPacket = "packet"

// PacketSpec declares the capabilities granted to EventPacket hooks.
// Hooks may read and mutate known packet fields, read and write packet
// metadata, emit logs, and drop packets.
var PacketSpec = hook.EventSpec{
	Name:         EventPacket,
	Capabilities: hook.CapAll,
	WritableFields: []string{
		"src", "src_ip", "src_port",
		"dst", "dst_ip", "dst_port",
		"proto", "payload", "size",
		"ingress_iface", "egress_iface", "name",
	},
}

// Option configures a passthrough Transformer.
type Option func(*options) error

type options struct {
	name  string
	hooks []hook.Registration
}

// WithName sets the transformer's module name.
func WithName(name string) Option {
	return func(o *options) error {
		if name == "" {
			return fmt.Errorf("passthrough name must not be empty")
		}
		o.name = name
		return nil
	}
}

// WithHook registers a generic hook.Hook for the named event.
// Supported events: EventPacket ("packet").
func WithHook(event string, h hook.Hook) Option {
	return func(o *options) error {
		if event == "" {
			return fmt.Errorf("passthrough hook event must not be empty")
		}
		if h == nil {
			return fmt.Errorf("passthrough hook for event %q must not be nil", event)
		}
		o.hooks = append(o.hooks, hook.Registration{Event: event, Hook: h})
		return nil
	}
}

// Transformer forwards packets unchanged unless attached packet hooks drop or
// mutate them. It is safe for concurrent use by multiple goroutines and
// implements io.Closer to release any closable hooks.
type Transformer struct {
	name      string
	hooks     *hook.Runner
	closeOnce sync.Once
}

var (
	_ module.Transformer = (*Transformer)(nil)
	_ io.Closer          = (*Transformer)(nil)
)

// New constructs a passthrough Transformer with the supplied options.
func New(opts ...Option) (*Transformer, error) {
	o := options{
		name: "passthrough",
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("passthrough option must not be nil")
		}
		if err := opt(&o); err != nil {
			return nil, err
		}
	}

	runner, err := hook.NewRunnerWith([]hook.EventSpec{PacketSpec}, o.hooks)
	if err != nil {
		return nil, fmt.Errorf("passthrough %q: %w", o.name, err)
	}

	return &Transformer{
		name:  o.name,
		hooks: runner,
	}, nil
}

// Name returns the transformer's module name.
func (t *Transformer) Name() string {
	return t.name
}

// Close closes any closable hooks attached to the transformer.
// Safe to call multiple times.
func (t *Transformer) Close() error {
	var err error
	t.closeOnce.Do(func() {
		err = t.hooks.Close()
	})
	return err
}

// Process forwards pkt unchanged if no packet hooks are registered; otherwise
// invokes all registered "packet" hooks and applies any verdict, field
// mutations, and metadata changes.
func (t *Transformer) Process(ctx context.Context, pkt *packet.Packet) (*packet.Packet, module.Action, error) {
	if pkt == nil {
		return nil, module.Drop, fmt.Errorf("passthrough %q: nil packet", t.name)
	}
	if !t.hooks.Has(EventPacket) {
		return pkt, module.Continue, nil
	}

	ev, err := t.hooks.NewEvent(EventPacket, t.name)
	if err != nil {
		return nil, module.Drop, fmt.Errorf("passthrough %q: %w", t.name, err)
	}
	ev.WithField("src", addrPortString(pkt.Src)).
		WithField("src_ip", addrString(pkt.Src.Addr())).
		WithField("src_port", int(pkt.Src.Port())).
		WithField("dst", addrPortString(pkt.Dst)).
		WithField("dst_ip", addrString(pkt.Dst.Addr())).
		WithField("dst_port", int(pkt.Dst.Port())).
		WithField("proto", pkt.Proto.String()).
		WithField("payload", pkt.Payload).
		WithField("size", int(pkt.Size)).
		WithField("ingress_iface", pkt.IngressIface).
		WithField("egress_iface", pkt.EgressIface).
		WithField("name", pkt.Name).
		WithMeta(pkt.Meta).
		WithOnFieldSet(syncPacketFieldAliases)

	if pkt.Flow != nil {
		ev.WithFlow(hook.FlowInfo{
			ID:         uint64(pkt.Flow.ID()),
			State:      pkt.Flow.State().String(),
			Direction:  pkt.Direction.String(),
			FwdPackets: pkt.Flow.FwdPackets(),
			FwdBytes:   pkt.Flow.FwdBytes(),
			RevPackets: pkt.Flow.RevPackets(),
			RevBytes:   pkt.Flow.RevBytes(),
		}, pkt.Flow.Meta())
	}

	origRaw, hadOrigRaw := pkt.GetMeta(packet.MetaCaptureRaw)

	act, err := t.hooks.Run(ctx, ev)
	if err != nil {
		return nil, module.Drop, fmt.Errorf("passthrough %q: %w", t.name, err)
	}
	if act == hook.Deny {
		return nil, module.Drop, nil
	}

	wireChanged, err := applyChangedFields(pkt, ev)
	if err != nil {
		return nil, module.Drop, fmt.Errorf("passthrough %q: %w", t.name, err)
	}

	pkt.Meta = ev.Meta()
	if pkt.Flow != nil && ev.FlowMetaChanged() {
		set, del := ev.FlowMetaDelta()
		pkt.Flow.ApplyMetaDelta(set, del)
	}
	if wireChanged {
		if curRaw, ok := pkt.GetMeta(packet.MetaCaptureRaw); !ok {
			if pkt.Meta != nil {
				delete(pkt.Meta, packet.MetaCaptureOrigLen)
			}
		} else if hadOrigRaw && sameCaptureRaw(origRaw, curRaw) {
			pkt.InvalidateCaptureRaw()
		}
	}

	return pkt, module.Continue, nil
}

func applyChangedFields(pkt *packet.Packet, ev *hook.Event) (bool, error) {
	wireChanged := false
	for _, key := range ev.ChangedKeys() {
		val, ok := ev.Field(key)
		if !ok {
			continue
		}
		if err := applyField(pkt, key, val); err != nil {
			return false, err
		}
		if isWireField(key) {
			wireChanged = true
		}
	}
	return wireChanged, nil
}

func isWireField(key string) bool {
	switch key {
	case "src", "src_ip", "src_port", "dst", "dst_ip", "dst_port", "proto", "payload":
		return true
	default:
		return false
	}
}

func sameCaptureRaw(a, b any) bool {
	ab, okA := asRawBytes(a)
	bb, okB := asRawBytes(b)
	return okA && okB && bytes.Equal(ab, bb)
}

func asRawBytes(v any) ([]byte, bool) {
	switch x := v.(type) {
	case []byte:
		return x, true
	case string:
		return []byte(x), true
	default:
		return nil, false
	}
}

func syncPacketFieldAliases(ev *hook.Event, key string, val any) {
	switch key {
	case "src", "dst":
		s, err := toString(key, val)
		if err != nil {
			return
		}
		if s == "" {
			ev.WithField(key+"_ip", "").WithField(key+"_port", 0)
			return
		}
		if ap, err := netip.ParseAddrPort(s); err == nil {
			ev.WithField(key+"_ip", ap.Addr().String()).WithField(key+"_port", int(ap.Port()))
		}
	case "src_ip", "dst_ip":
		base := key[:3]
		s, err := toString(key, val)
		if err != nil {
			return
		}
		var port uint16
		if pv, ok := ev.Field(base + "_port"); ok {
			if p, err := conv.ToUint16(pv); err == nil {
				port = p
			}
		}
		if s == "" {
			ev.WithField(base, "")
			return
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			ev.WithField(base, netip.AddrPortFrom(ip, port).String())
		}
	case "src_port", "dst_port":
		base := key[:3]
		p, err := conv.ToUint16(val)
		if err != nil {
			return
		}
		if iv, ok := ev.Field(base + "_ip"); ok {
			if s, err := toString(base+"_ip", iv); err == nil && s != "" {
				if ip, err := netip.ParseAddr(s); err == nil {
					ev.WithField(base, netip.AddrPortFrom(ip, p).String())
				}
			}
		}
	case "payload":
		if raw, err := toBytes(key, val); err == nil {
			ev.WithField("size", len(raw))
		}
	}
}

func applyAddrPort(dst *netip.AddrPort, key string, val any) error {
	s, err := toString(key, val)
	if err != nil {
		return err
	}
	if s == "" {
		*dst = netip.AddrPort{}
		return nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return fmt.Errorf("field %q: invalid address:port %q: %w", key, s, err)
	}
	*dst = ap
	return nil
}

func applyIP(dst *netip.AddrPort, key string, val any) error {
	s, err := toString(key, val)
	if err != nil {
		return err
	}
	if s == "" {
		*dst = netip.AddrPortFrom(netip.Addr{}, dst.Port())
		return nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return fmt.Errorf("field %q: invalid IP %q: %w", key, s, err)
	}
	*dst = netip.AddrPortFrom(ip, dst.Port())
	return nil
}

func applyPort(dst *netip.AddrPort, key string, val any) error {
	port, err := conv.ToUint16(val)
	if err != nil {
		return fmt.Errorf("field %q: %w", key, err)
	}
	*dst = netip.AddrPortFrom(dst.Addr(), port)
	return nil
}

func applyField(pkt *packet.Packet, key string, val any) error {
	switch key {
	case "src":
		return applyAddrPort(&pkt.Src, key, val)
	case "src_ip":
		return applyIP(&pkt.Src, key, val)
	case "src_port":
		return applyPort(&pkt.Src, key, val)
	case "dst":
		return applyAddrPort(&pkt.Dst, key, val)
	case "dst_ip":
		return applyIP(&pkt.Dst, key, val)
	case "dst_port":
		return applyPort(&pkt.Dst, key, val)
	case "proto":
		switch v := val.(type) {
		case proto.Proto:
			pkt.Proto = v
		case string, []byte:
			s, _ := toString(key, val)
			pr, err := proto.Parse(s)
			if err != nil {
				return fmt.Errorf("field %q: %w", key, err)
			}
			pkt.Proto = pr
		default:
			n, err := conv.ToInt64(val)
			if err != nil {
				return fmt.Errorf("field %q: %w", key, err)
			}
			if n < 0 || n > math.MaxUint8 {
				return fmt.Errorf("field %q: value %d out of range [0, 255]", key, n)
			}
			pkt.Proto = proto.Proto(n)
		}
	case "payload":
		raw, err := toBytes(key, val)
		if err != nil {
			return err
		}
		pkt.SetPayload(raw)
	case "size":
		n, err := conv.ToUint32(val)
		if err != nil {
			return fmt.Errorf("field %q: %w", key, err)
		}
		pkt.Size = n
	case "ingress_iface":
		s, err := toString(key, val)
		if err != nil {
			return err
		}
		pkt.IngressIface = s
	case "egress_iface":
		s, err := toString(key, val)
		if err != nil {
			return err
		}
		pkt.EgressIface = s
	case "name":
		s, err := toString(key, val)
		if err != nil {
			return err
		}
		pkt.Name = s
	default:
		return fmt.Errorf("unknown field %q", key)
	}
	return nil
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
	switch v := val.(type) {
	case string:
		return v, nil
	case []byte:
		return string(v), nil
	default:
		return "", fmt.Errorf("field %q: expected string, got %T", field, val)
	}
}

func toBytes(field string, val any) ([]byte, error) {
	switch v := val.(type) {
	case nil:
		return nil, nil
	case []byte:
		return bytes.Clone(v), nil
	case string:
		if len(v) == 0 {
			return nil, nil
		}
		return []byte(v), nil
	default:
		return nil, fmt.Errorf("field %q: expected string or bytes, got %T", field, val)
	}
}
