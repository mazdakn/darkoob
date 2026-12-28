// Package netutil provides small networking helpers shared across darkoob I/O
// packages.
package netutil

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

// RawIPLoopConfig configures RunRawIPLoop for raw L3 packet inputs
// (modules/io/afpacket, modules/io/tun).
type RawIPLoopConfig struct {
	Label         string
	Name          string
	BufSize       int
	MaxPackets    int
	Logger        *slog.Logger
	ResetDeadline func()
	Wake          func()
	Read          func(buf []byte) (capLen int, origLen uint32, iface string, ts time.Time, err error)
}

// RunRawIPLoop runs the standard raw IPv4/IPv6 read-decode-emit loop until
// ctx is canceled, EOF/close occurs, MaxPackets is reached, or a fatal read
// error is returned.
func RunRawIPLoop(ctx context.Context, emit engine.EmitFunc, cfg RawIPLoopConfig) error {
	if emit == nil {
		return fmt.Errorf("%s %q: emit function must not be nil", cfg.Label, cfg.Name)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	stopWake := WakeOnCancel(ctx, cfg.ResetDeadline, cfg.Wake)
	defer stopWake()

	buf := make([]byte, cfg.BufSize)
	captured := 0

	for {
		if ctx.Err() != nil {
			return nil
		}

		capLen, origLen, iface, ts, err := cfg.Read(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if IsReadTimeout(err) {
				if cfg.ResetDeadline != nil {
					cfg.ResetDeadline()
				}
				continue
			}
			return fmt.Errorf("%s %q read: %w", cfg.Label, cfg.Name, err)
		}
		if capLen <= 0 {
			continue
		}
		if ts.IsZero() {
			ts = time.Now()
		}

		pkt, ok := DecodeRawIP(buf[:capLen], origLen, iface, ts)
		if !ok {
			continue
		}

		if err := emit(ctx, pkt); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			cfg.Logger.Error(cfg.Label+" emit error", "module", cfg.Name, "err", err)
		}

		captured++
		if cfg.MaxPackets > 0 && captured >= cfg.MaxPackets {
			return nil
		}
	}
}

// LinkTypeRaw is the libpcap LINKTYPE/DLT value for Raw IP (IPv4/IPv6 without
// link-layer headers).
const LinkTypeRaw uint32 = 101

const (
	ipv4MinHeaderLen = 20
	ipv6HeaderLen    = 40
	udpHeaderLen     = 8
	tcpMinHeaderLen  = 20
	icmpMinHeaderLen = 4
	icmpEchoHdrLen   = 8

	ipv6ExtHopByHop  = 0
	ipv6ExtRouting   = 43
	ipv6ExtFragment  = 44
	ipv6ExtAuth      = 51
	ipv6ExtDestOpts  = 60
	ipv6FragHdrBytes = 8

	tcpOptEnd = 0
	tcpOptNOP = 1
	tcpOptMSS = 2
)

type decodedL3 struct {
	srcIP            netip.Addr
	dstIP            netip.Addr
	proto            proto.Proto
	l4Start          int
	l4End            int
	isNonInitialFrag bool
	ipHdr            packet.IPHeader
}

func parseIPv4Bounds(raw []byte, strict bool) (ihl, l4End int, ok bool) {
	if len(raw) < ipv4MinHeaderLen {
		return 0, 0, false
	}
	ihl = int(raw[0]&0x0f) * 4
	if ihl < ipv4MinHeaderLen || ihl > len(raw) {
		return 0, 0, false
	}
	totLen := int(binary.BigEndian.Uint16(raw[2:4]))
	if strict {
		if totLen < ihl || totLen > len(raw) {
			return 0, 0, false
		}
		return ihl, totLen, true
	}
	if totLen > 0 && totLen < ihl {
		return 0, 0, false
	}
	l4End = len(raw)
	if totLen >= ihl && totLen < l4End {
		l4End = totLen
	}
	return ihl, l4End, true
}

func decodeIPv4(raw []byte) (decodedL3, bool) {
	ihl, l4End, ok := parseIPv4Bounds(raw, false)
	if !ok {
		return decodedL3{}, false
	}
	fragField := binary.BigEndian.Uint16(raw[6:8])
	fragOff := fragField & 0x1fff

	var ipFlags packet.IPFlags
	if fragField&0x8000 != 0 {
		ipFlags |= packet.IPFlagEvil
	}
	if fragField&0x4000 != 0 {
		ipFlags |= packet.IPFlagDF
	}
	if fragField&0x2000 != 0 {
		ipFlags |= packet.IPFlagMF
	}

	return decodedL3{
		srcIP:            netip.AddrFrom4([4]byte(raw[12:16])),
		dstIP:            netip.AddrFrom4([4]byte(raw[16:20])),
		proto:            proto.Proto(raw[9]),
		l4Start:          ihl,
		l4End:            l4End,
		isNonInitialFrag: fragOff != 0,
		ipHdr: packet.IPHeader{
			Version:    4,
			TTL:        raw[8],
			DSCP:       raw[1] >> 2,
			ECN:        raw[1] & 0x03,
			Flags:      ipFlags,
			FragOffset: fragOff,
			HeaderLen:  uint16(ihl),
			ID:         uint32(binary.BigEndian.Uint16(raw[4:6])),
		},
	}, true
}

func decodeIPv6(raw []byte) (decodedL3, bool) {
	if len(raw) < ipv6HeaderLen {
		return decodedL3{}, false
	}
	vtf := binary.BigEndian.Uint32(raw[0:4])
	tc := uint8((vtf >> 20) & 0xff)
	payloadLen := int(binary.BigEndian.Uint16(raw[4:6]))
	l4End := len(raw)
	if (payloadLen > 0 || raw[6] != ipv6ExtHopByHop) && ipv6HeaderLen+payloadLen < l4End {
		l4End = ipv6HeaderLen + payloadLen
	}

	out := decodedL3{
		srcIP: netip.AddrFrom16([16]byte(raw[8:24])),
		dstIP: netip.AddrFrom16([16]byte(raw[24:40])),
		l4End: l4End,
		ipHdr: packet.IPHeader{
			Version:   6,
			TTL:       raw[7],
			DSCP:      tc >> 2,
			ECN:       tc & 0x03,
			FlowLabel: vtf & 0x000fffff,
		},
	}

	nextHdr := raw[6]
	offset := ipv6HeaderLen
extLoop:
	for offset < l4End {
		switch nextHdr {
		case ipv6ExtHopByHop, ipv6ExtRouting, ipv6ExtDestOpts, ipv6ExtAuth:
			if offset+2 > l4End {
				break extLoop
			}
			extLen := (int(raw[offset+1]) + 1) * 8
			if nextHdr == ipv6ExtAuth {
				extLen = (int(raw[offset+1]) + 2) * 4
			}
			if offset+extLen > l4End {
				break extLoop
			}
			nextHdr = raw[offset]
			offset += extLen
		case ipv6ExtFragment:
			if offset+ipv6FragHdrBytes > l4End {
				break extLoop
			}
			fragField := binary.BigEndian.Uint16(raw[offset+2 : offset+4])
			fragOff := fragField >> 3
			if fragField&0x0001 != 0 {
				out.ipHdr.Flags |= packet.IPFlagMF
			}
			out.ipHdr.FragOffset = fragOff
			out.ipHdr.ID = binary.BigEndian.Uint32(raw[offset+4 : offset+8])
			nextHdr = raw[offset]
			offset += ipv6FragHdrBytes
			if fragOff != 0 {
				out.isNonInitialFrag = true
				break extLoop
			}
		default:
			break extLoop
		}
	}
	out.ipHdr.HeaderLen = uint16(min(offset, 0xffff))
	out.proto = proto.Proto(nextHdr)
	out.l4Start = offset
	return out, true
}

type decodedL4 struct {
	srcPort  uint16
	dstPort  uint16
	payStart int
	payEnd   int
	hasTCP   bool
	tcpHdr   packet.TCPHeader
	hasICMP  bool
	icmpHdr  packet.ICMPHeader
}

func decodeL4(l3 decodedL3, l4 []byte) decodedL4 {
	out := decodedL4{payStart: l3.l4Start, payEnd: l3.l4End}
	if l3.isNonInitialFrag {
		return out
	}
	switch l3.proto {
	case proto.UDP:
		out.payStart, out.payEnd = 0, 0
		if len(l4) >= udpHeaderLen {
			out.srcPort = binary.BigEndian.Uint16(l4[0:2])
			out.dstPort = binary.BigEndian.Uint16(l4[2:4])
			udpLen := int(binary.BigEndian.Uint16(l4[4:6]))
			if udpLen > 0 && udpLen < udpHeaderLen {
				return out
			}
			end := len(l4)
			if udpLen >= udpHeaderLen && udpLen < end {
				end = udpLen
			}
			out.payStart = l3.l4Start + udpHeaderLen
			out.payEnd = l3.l4Start + end
		}
	case proto.TCP:
		out.payStart, out.payEnd = 0, 0
		if len(l4) >= tcpMinHeaderLen {
			out.srcPort = binary.BigEndian.Uint16(l4[0:2])
			out.dstPort = binary.BigEndian.Uint16(l4[2:4])
			dataOff := int(l4[12]>>4) * 4
			out.hasTCP = true
			out.tcpHdr = packet.TCPHeader{
				Seq:        binary.BigEndian.Uint32(l4[4:8]),
				Ack:        binary.BigEndian.Uint32(l4[8:12]),
				Window:     binary.BigEndian.Uint16(l4[14:16]),
				Checksum:   binary.BigEndian.Uint16(l4[16:18]),
				Urgent:     binary.BigEndian.Uint16(l4[18:20]),
				DataOffset: uint8(dataOff),
				Flags:      packet.TCPFlags(l4[13]),
			}
			if dataOff >= tcpMinHeaderLen && dataOff <= len(l4) {
				if dataOff > tcpMinHeaderLen {
					out.tcpHdr.MSS = parseTCPMSS(l4[tcpMinHeaderLen:dataOff])
				}
				out.payStart = l3.l4Start + dataOff
				out.payEnd = l3.l4End
			}
		}
	case proto.ICMP, proto.ICMPv6:
		if len(l4) >= icmpMinHeaderLen {
			out.hasICMP = true
			out.icmpHdr = packet.ICMPHeader{
				Type:     l4[0],
				Code:     l4[1],
				Checksum: binary.BigEndian.Uint16(l4[2:4]),
			}
			if len(l4) >= icmpEchoHdrLen && isICMPEcho(l3.proto, out.icmpHdr.Type) {
				out.icmpHdr.ID = binary.BigEndian.Uint16(l4[4:6])
				out.icmpHdr.Seq = binary.BigEndian.Uint16(l4[6:8])
			}
		}
	}
	return out
}

// DecodeRawIP parses a raw IPv4 or IPv6 packet (no link-layer header) into a
// darkoob Packet, populating decoded L3/L4 headers (IP, TCP, ICMP) while
// preserving raw bytes and capture metadata in Packet.Capture.
// Non-IP or malformed packets return (nil, false).
func DecodeRawIP(raw []byte, origLen uint32, iface string, ts time.Time) (*packet.Packet, bool) {
	return decodeRawIPFrame(raw, 0, LinkTypeRaw, origLen, iface, ts, true)
}

// DecodeRawIPOwned is like DecodeRawIP but takes ownership of raw without
// copying it. Callers must not mutate raw after calling DecodeRawIPOwned.
func DecodeRawIPOwned(raw []byte, origLen uint32, iface string, ts time.Time) (*packet.Packet, bool) {
	return decodeRawIPFrame(raw, 0, LinkTypeRaw, origLen, iface, ts, false)
}

// DecodeRawIPFrame parses an IPv4 or IPv6 packet starting at raw[l3Offset:]
// while preserving the full link-layer frame in Packet.Capture.Raw with a
// single copy and sub-slicing Packet.Payload from that same buffer.
func DecodeRawIPFrame(raw []byte, l3Offset int, linkType, origLen uint32, iface string, ts time.Time) (*packet.Packet, bool) {
	return decodeRawIPFrame(raw, l3Offset, linkType, origLen, iface, ts, true)
}

func decodeRawIPFrame(raw []byte, l3Offset int, linkType, origLen uint32, iface string, ts time.Time, cloneRaw bool) (*packet.Packet, bool) {
	if l3Offset < 0 || l3Offset >= len(raw) {
		return nil, false
	}
	l3Raw := raw[l3Offset:]

	var (
		l3 decodedL3
		ok bool
	)
	switch l3Raw[0] >> 4 {
	case 4:
		l3, ok = decodeIPv4(l3Raw)
	case 6:
		l3, ok = decodeIPv6(l3Raw)
	}
	if !ok {
		return nil, false
	}

	l4 := decodeL4(l3, l3Raw[l3.l4Start:l3.l4End])

	if origLen < uint32(len(raw)) {
		origLen = uint32(len(raw))
	}

	// Preserve wire bytes (copying when raw is borrowed) and sub-slice Payload
	// with a capped capacity so append(pkt.Payload, ...) cannot overwrite raw.
	rawBuf := raw
	if cloneRaw {
		rawBuf = bytes.Clone(raw)
	}
	var payload []byte
	if l4.payStart < l4.payEnd {
		start := l3Offset + l4.payStart
		end := l3Offset + l4.payEnd
		payload = rawBuf[start:end:end]
	}

	capture := packet.CaptureMeta{
		Raw:         rawBuf,
		Timestamp:   ts,
		LinkType:    linkType,
		HasLinkType: true,
		OrigLen:     origLen,
	}

	// Allocate Packet + headers + CaptureMeta in a single slab (2 total allocs
	// per decoded packet: the slab and rawCopy).
	var pkt *packet.Packet
	switch {
	case l4.hasTCP:
		s := &decodedTCPPacket{ip: l3.ipHdr, tcp: l4.tcpHdr, capture: capture}
		s.pkt.IP = &s.ip
		s.pkt.TCP = &s.tcp
		s.pkt.Capture = &s.capture
		pkt = &s.pkt
	case l4.hasICMP:
		s := &decodedICMPPacket{ip: l3.ipHdr, icmp: l4.icmpHdr, capture: capture}
		s.pkt.IP = &s.ip
		s.pkt.ICMP = &s.icmp
		s.pkt.Capture = &s.capture
		pkt = &s.pkt
	default:
		s := &decodedIPPacket{ip: l3.ipHdr, capture: capture}
		s.pkt.IP = &s.ip
		s.pkt.Capture = &s.capture
		pkt = &s.pkt
	}

	pkt.Src = netip.AddrPortFrom(l3.srcIP, l4.srcPort)
	pkt.Dst = netip.AddrPortFrom(l3.dstIP, l4.dstPort)
	pkt.Proto = l3.proto
	pkt.Payload = payload
	pkt.Size = origLen
	pkt.IngressIface = iface
	return pkt, true
}

type decodedIPPacket struct {
	pkt     packet.Packet
	ip      packet.IPHeader
	capture packet.CaptureMeta
}

type decodedTCPPacket struct {
	pkt     packet.Packet
	ip      packet.IPHeader
	tcp     packet.TCPHeader
	capture packet.CaptureMeta
}

type decodedICMPPacket struct {
	pkt     packet.Packet
	ip      packet.IPHeader
	icmp    packet.ICMPHeader
	capture packet.CaptureMeta
}

func parseTCPMSS(opts []byte) uint16 {
	for i := 0; i < len(opts); {
		kind := opts[i]
		switch kind {
		case tcpOptEnd:
			return 0
		case tcpOptNOP:
			i++
		default:
			if i+1 >= len(opts) {
				return 0
			}
			optLen := int(opts[i+1])
			if optLen < 2 || i+optLen > len(opts) {
				return 0
			}
			if kind == tcpOptMSS && optLen == 4 {
				return binary.BigEndian.Uint16(opts[i+2 : i+4])
			}
			i += optLen
		}
	}
	return 0
}

func isICMPEcho(p proto.Proto, typ uint8) bool {
	if p == proto.ICMP {
		return typ == 0 || typ == 8
	}
	return typ == 128 || typ == 129
}

// ExtractRawIP extracts a raw IPv4 or IPv6 packet from pkt, preferring
// Packet.Capture.Raw, synthesizing a Raw IPv4/IPv6 + UDP frame when pkt is a
// decoded UDP packet with valid endpoints, and otherwise falling back to
// pkt.Payload when it contains a valid IPv4/IPv6 header.
func ExtractRawIP(pkt *packet.Packet) ([]byte, error) {
	raw, _, err := ExtractRawIPWithOwnership(pkt)
	return raw, err
}

// ExtractRawIPWithOwnership behaves like ExtractRawIP and also reports whether
// the returned slice is freshly allocated (owned == true) or aliases pkt.
func ExtractRawIPWithOwnership(pkt *packet.Packet) (raw []byte, owned bool, err error) {
	if pkt == nil {
		return nil, false, fmt.Errorf("nil packet")
	}
	if pkt.Capture != nil && (!pkt.Capture.HasLinkType || pkt.Capture.LinkType == LinkTypeRaw) && isRawIP(pkt.Capture.Raw) {
		return pkt.Capture.Raw, false, nil
	}
	if pkt.Proto == proto.UDP && pkt.Src.IsValid() && pkt.Dst.IsValid() {
		synth, err := SynthesizeRawUDP(pkt.Src, pkt.Dst, pkt.Payload)
		return synth, err == nil, err
	}
	if pkt.Proto == 0 && pkt.IP == nil && pkt.TCP == nil && pkt.ICMP == nil && !pkt.Src.IsValid() && !pkt.Dst.IsValid() && isRawIP(pkt.Payload) {
		return pkt.Payload, false, nil
	}
	return nil, false, fmt.Errorf("packet does not contain raw IPv4/IPv6 bytes")
}

func isRawIP(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	switch b[0] >> 4 {
	case 4:
		_, _, ok := parseIPv4Bounds(b, true)
		return ok
	case 6:
		if len(b) < ipv6HeaderLen {
			return false
		}
		payloadLen := int(binary.BigEndian.Uint16(b[4:6]))
		return ipv6HeaderLen+payloadLen <= len(b)
	default:
		return false
	}
}
