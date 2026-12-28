package packet

import (
	"bytes"
	"fmt"
	"math"
	"net/netip"
	"unsafe"

	"github.com/mazdakn/darkoob/internal/util"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/proto"
)

type Packet struct {
	Src netip.AddrPort
	Dst netip.AddrPort

	Proto proto.Proto

	// Payload holds the packet's L4 payload bytes (or raw frame bytes for
	// non-IP captures). For decoded L3 packets, Payload may sub-slice
	// Capture.Raw; treat its backing array as read-only and use SetPayload or
	// SetPayloadOwned when modifying payload contents so stale raw capture
	// bytes are invalidated.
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

	// Decoded L3/L4 wire headers and capture metadata when available (e.g.
	// from modules/io/afpacket, modules/io/tun, modules/io/wireguard, or
	// modules/io/pcap). Nil for L4 socket inputs.
	IP      *IPHeader
	TCP     *TCPHeader
	ICMP    *ICMPHeader
	Capture *CaptureMeta

	// Flow points to the bidirectional pipeline flow/session associated with
	// this packet when Engine flow tracking is enabled (nil when untracked).
	// Cloned packets intentionally share the same *flow.Flow pointer.
	Flow *flow.Flow
	// Direction indicates whether this packet is travelling forward (initiator
	// to responder) or reverse within Flow.
	Direction flow.Direction

	// EOF marks a stream-oriented end-of-stream (half-close / FIN) control
	// signal emitted by stream inputs such as modules/io/tcp. Stream EOF
	// packets carry no payload and propagate via engine.ControlTransformer and
	// engine.ControlOutput without triggering data-plane transformers, filters,
	// or packet counters.
	EOF bool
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

// DelMeta removes key from p.Meta.
func (p *Packet) DelMeta(key string) {
	if p == nil || key == "" || p.Meta == nil {
		return
	}
	delete(p.Meta, key)
}

// InvalidateCaptureRaw removes cached raw capture wire bytes and original wire
// length metadata (Capture.Raw and Capture.OrigLen). Callers that mutate
// wire-level fields (Src, Dst, Proto, Payload) should call this so downstream
// L3 sinks do not emit stale pre-mutation bytes.
func (p *Packet) InvalidateCaptureRaw() {
	if p == nil || p.Capture == nil {
		return
	}
	p.Capture.Raw = nil
	p.Capture.OrigLen = 0
}

// SetPayload replaces p.Payload with a copy of payload, adjusts p.Size to
// reflect the length change while preserving header overhead when p.Size > 0,
// and invalidates any cached raw capture bytes.
func (p *Packet) SetPayload(payload []byte) {
	if p == nil {
		return
	}
	p.SetPayloadOwned(bytes.Clone(payload))
}

// SetPayloadOwned replaces p.Payload with payload without copying, taking
// ownership of the slice. It adjusts p.Size and invalidates cached raw capture
// bytes identically to SetPayload.
func (p *Packet) SetPayloadOwned(payload []byte) {
	if p == nil {
		return
	}
	p.InvalidateCaptureRaw()
	oldLen := len(p.Payload)
	p.Payload = payload
	newLen := len(p.Payload)
	adjusted := max(int64(p.Size)+int64(newLen-oldLen), int64(newLen))
	p.Size = uint32(min(adjusted, math.MaxUint32))
}

// Clone returns a copy of p with an independent Payload slice, deep-cloned
// Meta map, and copied L3/L4/capture header structs so concurrent fan-out
// branches cannot race on shared buffers or nested metadata values.
func (p *Packet) Clone() *Packet {
	if p == nil {
		return nil
	}
	if p.IP == nil && p.TCP == nil && p.ICMP == nil && p.Capture == nil {
		cp := *p
		cp.Payload = bytes.Clone(p.Payload)
		cp.Meta = util.CloneMap(p.Meta)
		return &cp
	}

	var cp *Packet
	switch {
	case p.IP != nil && p.Capture != nil && p.TCP == nil && p.ICMP == nil:
		var slab struct {
			pkt     Packet
			ip      IPHeader
			capture CaptureMeta
		}
		slab.pkt = *p
		slab.ip = *p.IP
		slab.pkt.IP = &slab.ip
		clonePayloadAndCapture(&slab.pkt, p, &slab.capture)
		cp = &slab.pkt
	case p.IP != nil && p.TCP != nil && p.Capture != nil && p.ICMP == nil:
		var slab struct {
			pkt     Packet
			ip      IPHeader
			tcp     TCPHeader
			capture CaptureMeta
		}
		slab.pkt = *p
		slab.ip = *p.IP
		slab.tcp = *p.TCP
		slab.pkt.IP = &slab.ip
		slab.pkt.TCP = &slab.tcp
		clonePayloadAndCapture(&slab.pkt, p, &slab.capture)
		cp = &slab.pkt
	case p.IP != nil && p.ICMP != nil && p.Capture != nil && p.TCP == nil:
		var slab struct {
			pkt     Packet
			ip      IPHeader
			icmp    ICMPHeader
			capture CaptureMeta
		}
		slab.pkt = *p
		slab.ip = *p.IP
		slab.icmp = *p.ICMP
		slab.pkt.IP = &slab.ip
		slab.pkt.ICMP = &slab.icmp
		clonePayloadAndCapture(&slab.pkt, p, &slab.capture)
		cp = &slab.pkt
	default:
		var slab struct {
			pkt     Packet
			ip      IPHeader
			tcp     TCPHeader
			icmp    ICMPHeader
			capture CaptureMeta
		}
		slab.pkt = *p
		if p.IP != nil {
			slab.ip = *p.IP
			slab.pkt.IP = &slab.ip
		}
		if p.TCP != nil {
			slab.tcp = *p.TCP
			slab.pkt.TCP = &slab.tcp
		}
		if p.ICMP != nil {
			slab.icmp = *p.ICMP
			slab.pkt.ICMP = &slab.icmp
		}
		clonePayloadAndCapture(&slab.pkt, p, &slab.capture)
		cp = &slab.pkt
	}
	cp.Meta = util.CloneMap(p.Meta)
	return cp
}

func clonePayloadAndCapture(dst, src *Packet, capDst *CaptureMeta) {
	if src.Capture != nil {
		*capDst = *src.Capture
		capDst.Raw = bytes.Clone(src.Capture.Raw)
		dst.Capture = capDst
		if off, ok := subsliceOffset(src.Capture.Raw, src.Payload); ok {
			end := off + len(src.Payload)
			dst.Payload = capDst.Raw[off:end:end]
			return
		}
	}
	dst.Payload = bytes.Clone(src.Payload)
}

func subsliceOffset(outer, inner []byte) (int, bool) {
	if len(inner) == 0 || len(outer) == 0 {
		return 0, false
	}
	base := uintptr(unsafe.Pointer(unsafe.SliceData(outer)))
	ptr := uintptr(unsafe.Pointer(unsafe.SliceData(inner)))
	if ptr < base {
		return 0, false
	}
	off := ptr - base
	if off > uintptr(len(outer)) || uintptr(len(inner)) > uintptr(len(outer))-off {
		return 0, false
	}
	return int(off), true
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
