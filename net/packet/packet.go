package packet

import (
	"bytes"
	"fmt"
	"math"
	"net/netip"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/internal/clone"
	"github.com/mazdakn/darkoob/net/proto"
)

// Well-known Packet.Meta keys shared by packet capture inputs (such as
// io/afpacket) and capture sinks (such as io/pcap).
const (
	// MetaCaptureRaw holds the raw captured packet bytes ([]byte).
	MetaCaptureRaw = "capture.raw"
	// MetaCaptureTimestamp holds the packet capture time (time.Time).
	MetaCaptureTimestamp = "capture.timestamp"
	// MetaCaptureLinkType holds the libpcap LINKTYPE/DLT identifier (uint32),
	// e.g., 101 for LINKTYPE_RAW (Raw IPv4/IPv6).
	MetaCaptureLinkType = "capture.link_type"
	// MetaCaptureOrigLen holds the original on-the-wire packet length before
	// snaplen truncation (uint32).
	MetaCaptureOrigLen = "capture.orig_len"
)

type Option func(*Packet) error

func WithName(name string) Option {
	return func(p *Packet) error {
		p.Name = name
		return nil
	}
}

func WithProto(p proto.Proto) Option {
	return func(pkt *Packet) error {
		pkt.Proto = p
		return nil
	}
}

func WithSrcPort(port uint16) Option {
	return func(p *Packet) error {
		p.Src = netip.AddrPortFrom(p.Src.Addr(), port)
		return nil
	}
}

func WithDstPort(port uint16) Option {
	return func(p *Packet) error {
		p.Dst = netip.AddrPortFrom(p.Dst.Addr(), port)
		return nil
	}
}

func WithSrcAddr(addr string) Option {
	return func(p *Packet) error {
		ip, err := netip.ParseAddr(addr)
		if err != nil {
			return fmt.Errorf("invalid source address: %q", addr)
		}
		p.Src = netip.AddrPortFrom(ip, p.Src.Port())
		return nil
	}
}

func WithDstAddr(addr string) Option {
	return func(p *Packet) error {
		ip, err := netip.ParseAddr(addr)
		if err != nil {
			return fmt.Errorf("invalid destination address: %q", addr)
		}
		p.Dst = netip.AddrPortFrom(ip, p.Dst.Port())
		return nil
	}
}

func WithSrcAddrPort(addrPort string) Option {
	return func(p *Packet) error {
		ap, err := netip.ParseAddrPort(addrPort)
		if err != nil {
			return fmt.Errorf("invalid source address:port: %q", addrPort)
		}
		p.Src = ap
		return nil
	}
}

func WithDstAddrPort(addrPort string) Option {
	return func(p *Packet) error {
		ap, err := netip.ParseAddrPort(addrPort)
		if err != nil {
			return fmt.Errorf("invalid destination address:port: %q", addrPort)
		}
		p.Dst = ap
		return nil
	}
}

func WithIngressIface(iface string) Option {
	return func(p *Packet) error {
		p.IngressIface = iface
		return nil
	}
}

func WithEgressIface(iface string) Option {
	return func(p *Packet) error {
		p.EgressIface = iface
		return nil
	}
}

func WithPayload(payload []byte) Option {
	return func(p *Packet) error {
		p.Payload = bytes.Clone(payload)
		return nil
	}
}

// WithSize sets the packet's full on-the-wire size, including headers. This
// is distinct from Payload, which callers may populate with only a slice of
// the packet's bytes (e.g. for payload matching) that does not reflect the
// packet's true size.
func WithSize(size uint32) Option {
	return func(p *Packet) error {
		p.Size = size
		return nil
	}
}

// WithMeta attaches a key/value entry to the packet's metadata map.
func WithMeta(key string, val any) Option {
	return func(p *Packet) error {
		if key == "" {
			return fmt.Errorf("metadata key must not be empty")
		}
		p.SetMeta(key, val)
		return nil
	}
}

// WithFlow attaches a tracked pipeline flow and direction to the packet.
func WithFlow(f *flow.Flow, dir flow.Direction) Option {
	return func(p *Packet) error {
		p.Flow = f
		p.Direction = dir
		return nil
	}
}

func New(opts ...Option) (*Packet, error) {
	var p Packet
	for _, o := range opts {
		if o == nil {
			return nil, fmt.Errorf("packet option must not be nil")
		}
		if err := o(&p); err != nil {
			return nil, err
		}
	}
	return &p, nil
}

type Packet struct {
	Src netip.AddrPort
	Dst netip.AddrPort

	Proto proto.Proto

	Payload []byte
	// Size is the packet's full on-the-wire size, including headers. Unlike
	// len(Payload), it reflects the true packet size even when Payload holds
	// only a partial slice of the packet's bytes.
	Size uint32

	IngressIface string
	EgressIface  string
	Name         string

	// Meta holds extensible per-packet pipeline metadata (e.g., filter traces,
	// session identifiers, or module-specific tags).
	Meta map[string]any

	// Flow points to the bidirectional pipeline flow/session associated with
	// this packet when Engine flow tracking is enabled (nil when untracked).
	// Cloned packets intentionally share the same *flow.Flow pointer.
	Flow *flow.Flow
	// Direction indicates whether this packet is travelling forward (initiator
	// to responder) or reverse within Flow.
	Direction flow.Direction
}

// SetMeta stores a key/value entry on the packet, initializing Meta lazily.
// Calls with a nil receiver or empty key are ignored.
func (p *Packet) SetMeta(key string, val any) {
	if p == nil || key == "" {
		return
	}
	if p.Meta == nil {
		p.Meta = make(map[string]any)
	}
	p.Meta[key] = val
}

// GetMeta returns the metadata value associated with key, if present.
func (p *Packet) GetMeta(key string) (any, bool) {
	if p == nil || p.Meta == nil {
		return nil, false
	}
	val, ok := p.Meta[key]
	return val, ok
}

// InvalidateCaptureRaw removes cached raw capture wire bytes and original wire
// length metadata (MetaCaptureRaw, MetaCaptureOrigLen). Callers that mutate
// wire-level fields (Src, Dst, Proto, Payload) should call this so downstream
// L3 sinks do not emit stale pre-mutation bytes.
func (p *Packet) InvalidateCaptureRaw() {
	if p == nil || p.Meta == nil {
		return
	}
	delete(p.Meta, MetaCaptureRaw)
	delete(p.Meta, MetaCaptureOrigLen)
}

// SetPayload replaces p.Payload with a copy of payload, adjusts p.Size to
// reflect the length change while preserving header overhead when p.Size > 0,
// and invalidates any cached raw capture bytes.
func (p *Packet) SetPayload(payload []byte) {
	if p == nil {
		return
	}
	p.InvalidateCaptureRaw()
	oldLen := len(p.Payload)
	p.Payload = bytes.Clone(payload)
	newLen := len(p.Payload)
	if p.Size == 0 {
		if uint64(newLen) > math.MaxUint32 {
			p.Size = math.MaxUint32
		} else {
			p.Size = uint32(newLen)
		}
		return
	}
	adjusted := int64(p.Size) + int64(newLen-oldLen)
	if adjusted < int64(newLen) {
		adjusted = int64(newLen)
	}
	if adjusted > math.MaxUint32 {
		adjusted = math.MaxUint32
	}
	p.Size = uint32(adjusted)
}

// Clone returns a copy of p with an independent Payload slice and deep-cloned
// Meta map so concurrent fan-out branches cannot race on shared buffers or
// nested metadata values.
func (p *Packet) Clone() *Packet {
	if p == nil {
		return nil
	}
	cp := *p
	cp.Payload = bytes.Clone(p.Payload)
	cp.Meta = clone.Map(p.Meta)
	return &cp
}

func (p *Packet) String() string {
	if p == nil {
		return "<nil>"
	}
	if p.Name != "" {
		return p.Name
	}
	return fmt.Sprintf("%s{%s->%s}", p.Proto, formatAddrPort(p.Src), formatAddrPort(p.Dst))
}

func formatAddrPort(ap netip.AddrPort) string {
	if ap.IsValid() {
		return ap.String()
	}
	return fmt.Sprintf("%s:%d", ap.Addr().String(), ap.Port())
}
