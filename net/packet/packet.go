package packet

import (
	"bytes"
	"fmt"
	"math"
	"net/netip"
	"time"

	"github.com/mazdakn/darkoob/internal/util"
	"github.com/mazdakn/darkoob/net/flow"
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

	// Decoded L3/L4 wire headers and capture metadata when available (e.g.
	// from io/afpacket, io/tun, io/wireguard, or io/pcap_reader). Nil for L4
	// socket inputs.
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
// Well-known capture metadata keys (MetaCapture*) fall back to p.Capture when
// not explicitly set in p.Meta.
func (p *Packet) GetMeta(key string) (any, bool) {
	if p == nil {
		return nil, false
	}
	if p.Meta != nil {
		if val, ok := p.Meta[key]; ok {
			return val, true
		}
	}
	if p.Capture != nil {
		switch key {
		case MetaCaptureRaw:
			if len(p.Capture.Raw) > 0 {
				return p.Capture.Raw, true
			}
		case MetaCaptureTimestamp:
			if !p.Capture.Timestamp.IsZero() {
				return p.Capture.Timestamp, true
			}
		case MetaCaptureLinkType:
			if p.Capture.HasLinkType {
				return p.Capture.LinkType, true
			}
		case MetaCaptureOrigLen:
			if p.Capture.OrigLen > 0 {
				return p.Capture.OrigLen, true
			}
		}
	}
	return nil, false
}

// DelMeta removes key from p.Meta (and clears the corresponding CaptureMeta
// field for well-known MetaCapture* keys).
func (p *Packet) DelMeta(key string) {
	if p == nil || key == "" {
		return
	}
	if p.Meta != nil {
		delete(p.Meta, key)
	}
	if p.Capture != nil {
		switch key {
		case MetaCaptureRaw:
			p.Capture.Raw = nil
		case MetaCaptureTimestamp:
			p.Capture.Timestamp = time.Time{}
		case MetaCaptureLinkType:
			p.Capture.LinkType = 0
			p.Capture.HasLinkType = false
		case MetaCaptureOrigLen:
			p.Capture.OrigLen = 0
		}
	}
}

// InvalidateCaptureRaw removes cached raw capture wire bytes and original wire
// length metadata (Capture.Raw/OrigLen and MetaCaptureRaw/MetaCaptureOrigLen).
// Callers that mutate wire-level fields (Src, Dst, Proto, Payload) should call
// this so downstream L3 sinks do not emit stale pre-mutation bytes.
func (p *Packet) InvalidateCaptureRaw() {
	if p == nil {
		return
	}
	if p.Capture != nil {
		p.Capture.Raw = nil
		p.Capture.OrigLen = 0
	}
	if p.Meta != nil {
		delete(p.Meta, MetaCaptureRaw)
		delete(p.Meta, MetaCaptureOrigLen)
	}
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

	// Allocate Packet and any attached header/capture structs in a single slab
	// to minimize heap allocations during fan-out cloning.
	var slab struct {
		pkt     Packet
		ip      IPHeader
		tcp     TCPHeader
		icmp    ICMPHeader
		capture CaptureMeta
	}
	slab.pkt = *p
	slab.pkt.Payload = bytes.Clone(p.Payload)
	slab.pkt.Meta = util.CloneMap(p.Meta)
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
	if p.Capture != nil {
		slab.capture = *p.Capture
		slab.capture.Raw = bytes.Clone(p.Capture.Raw)
		slab.pkt.Capture = &slab.capture
	}
	return &slab.pkt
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
