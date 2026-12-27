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
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

// DeadlineFile wraps an *os.File with deadline-unblocking ResetDeadline, Wake,
// and Close methods shared by Linux L3 packet readers (afpacket, tun).
type DeadlineFile struct {
	File *os.File
}

// ResetDeadline clears any prior read deadline on the underlying file.
func (d *DeadlineFile) ResetDeadline() { _ = d.File.SetReadDeadline(time.Time{}) }

// Wake unblocks any goroutine currently blocked in Read on the underlying file.
func (d *DeadlineFile) Wake() { _ = d.File.SetReadDeadline(time.Now()) }

// Close wakes blocked readers and closes the underlying file.
func (d *DeadlineFile) Close() error {
	d.Wake()
	return d.File.Close()
}

// WakeOnCancel clears any prior read deadline via reset, then schedules wake to
// run when ctx is canceled. The returned cleanup function is idempotent and
// blocks until any in-flight wake call has completed, preventing a delayed
// wakeup from racing with a subsequent Run restart.
func WakeOnCancel(ctx context.Context, reset, wake func()) func() {
	if reset != nil {
		reset()
	}
	if ctx == nil || wake == nil {
		return func() {}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		wake()
	})
	var once sync.Once
	return func() {
		once.Do(func() {
			if !stop() {
				<-done
			}
		})
	}
}

// NormalizeAddrPort unmaps IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
// so address comparisons and map keys remain canonical.
func NormalizeAddrPort(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// ValidateHostPort performs purely syntactic validation of a host:port address
// without DNS lookups or opening sockets.
func ValidateHostPort(addr string, allowEmptyHost, allowZeroPort bool) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address %q: %w", addr, err)
	}
	if !allowEmptyHost && host == "" {
		return fmt.Errorf("invalid address %q: host must not be empty", addr)
	}
	if portStr == "" {
		return fmt.Errorf("invalid address %q: port must not be empty", addr)
	}
	if n, err := strconv.ParseInt(portStr, 10, 64); err == nil {
		minPort := int64(1)
		if allowZeroPort {
			minPort = 0
		}
		if n < minPort || n > 65535 {
			return fmt.Errorf("invalid address %q: port %d out of range [%d, 65535]", addr, n, minPort)
		}
	} else if errors.Is(err, strconv.ErrRange) {
		return fmt.Errorf("invalid address %q: port %q out of range", addr, portStr)
	}
	return nil
}

// maxIfaceNameLen matches Linux IFNAMSIZ (16) minus the trailing NUL terminator.
const maxIfaceNameLen = 15

// ValidateIfaceName checks that name is a syntactically valid Linux network
// interface name (non-empty, <= 15 bytes, no path separators, traversal
// segments, whitespace, or control characters).
func ValidateIfaceName(name string) error {
	if name == "" {
		return fmt.Errorf("interface name must not be empty")
	}
	if len(name) > maxIfaceNameLen {
		return fmt.Errorf("interface name %q exceeds %d bytes", name, maxIfaceNameLen)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("invalid interface name %q", name)
	}
	if strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("interface name %q must not contain path separators", name)
	}
	if strings.IndexFunc(name, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return fmt.Errorf("interface name %q must not contain whitespace or control characters", name)
	}
	return nil
}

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
	Read          func(buf []byte) (capLen int, origLen uint32, iface string, err error)
}

// RunRawIPLoop runs the standard raw IPv4/IPv6 read-decode-emit loop until
// ctx is canceled, EOF/close occurs, MaxPackets is reached, or a fatal read
// error is returned.
func RunRawIPLoop(ctx context.Context, emit engine.EmitFunc, cfg RawIPLoopConfig) error {
	if emit == nil {
		return fmt.Errorf("%s %q: emit function must not be nil", cfg.Label, cfg.Name)
	}

	stopWake := WakeOnCancel(ctx, cfg.ResetDeadline, cfg.Wake)
	defer stopWake()

	buf := make([]byte, cfg.BufSize)
	captured := 0

	for {
		if ctx.Err() != nil {
			return nil
		}

		capLen, origLen, iface, err := cfg.Read(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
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

		pkt, ok := DecodeRawIP(buf[:capLen], origLen, iface, time.Now())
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

// DecodeRawIP parses a raw IPv4 or IPv6 packet (no link-layer header) into a
// darkoob Packet, populating decoded L3/L4 headers (IP, TCP, ICMP) while
// preserving raw bytes and capture metadata in Packet.Meta.
// Non-IP or malformed packets return (nil, false).
func DecodeRawIP(raw []byte, origLen uint32, iface string, ts time.Time) (*packet.Packet, bool) {
	if len(raw) == 0 {
		return nil, false
	}

	var (
		srcIP            netip.Addr
		dstIP            netip.Addr
		p                proto.Proto
		l4Start          int
		l4End            int
		isNonInitialFrag bool
		ipHdr            packet.IPHeader
	)

	switch raw[0] >> 4 {
	case 4:
		if len(raw) < ipv4MinHeaderLen {
			return nil, false
		}
		ihl := int(raw[0]&0x0f) * 4
		if ihl < ipv4MinHeaderLen || ihl > len(raw) {
			return nil, false
		}
		totLen := int(binary.BigEndian.Uint16(raw[2:4]))
		if totLen > 0 && totLen < ihl {
			return nil, false
		}
		l4Start = ihl
		l4End = len(raw)
		if totLen >= ihl && totLen < l4End {
			l4End = totLen
		}
		fragField := binary.BigEndian.Uint16(raw[6:8])
		fragOff := fragField & 0x1fff
		isNonInitialFrag = fragOff != 0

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

		ipHdr = packet.IPHeader{
			Version:    4,
			TTL:        raw[8],
			DSCP:       raw[1] >> 2,
			ECN:        raw[1] & 0x03,
			Flags:      ipFlags,
			FragOffset: fragOff,
			HeaderLen:  uint16(ihl),
			ID:         uint32(binary.BigEndian.Uint16(raw[4:6])),
		}

		srcIP = netip.AddrFrom4([4]byte(raw[12:16]))
		dstIP = netip.AddrFrom4([4]byte(raw[16:20]))
		p = proto.Proto(raw[9])

	case 6:
		if len(raw) < ipv6HeaderLen {
			return nil, false
		}
		vtf := binary.BigEndian.Uint32(raw[0:4])
		tc := uint8((vtf >> 20) & 0xff)
		payloadLen := int(binary.BigEndian.Uint16(raw[4:6]))
		l4End = len(raw)
		if (payloadLen > 0 || raw[6] != ipv6ExtHopByHop) && ipv6HeaderLen+payloadLen < l4End {
			l4End = ipv6HeaderLen + payloadLen
		}
		srcIP = netip.AddrFrom16([16]byte(raw[8:24]))
		dstIP = netip.AddrFrom16([16]byte(raw[24:40]))

		ipHdr = packet.IPHeader{
			Version:   6,
			TTL:       raw[7],
			DSCP:      tc >> 2,
			ECN:       tc & 0x03,
			FlowLabel: vtf & 0x000fffff,
		}

		nextHdr := raw[6]
		offset := ipv6HeaderLen
		for offset < l4End {
			switch nextHdr {
			case ipv6ExtHopByHop, ipv6ExtRouting, ipv6ExtDestOpts:
				if offset+2 > l4End {
					goto doneExt
				}
				extLen := (int(raw[offset+1]) + 1) * 8
				if offset+extLen > l4End {
					goto doneExt
				}
				nextHdr = raw[offset]
				offset += extLen
			case ipv6ExtAuth:
				if offset+2 > l4End {
					goto doneExt
				}
				extLen := (int(raw[offset+1]) + 2) * 4
				if offset+extLen > l4End {
					goto doneExt
				}
				nextHdr = raw[offset]
				offset += extLen
			case ipv6ExtFragment:
				if offset+ipv6FragHdrBytes > l4End {
					goto doneExt
				}
				fragField := binary.BigEndian.Uint16(raw[offset+2 : offset+4])
				fragOff := fragField >> 3
				if fragField&0x0001 != 0 {
					ipHdr.Flags |= packet.IPFlagMF
				}
				ipHdr.FragOffset = fragOff
				ipHdr.ID = binary.BigEndian.Uint32(raw[offset+4 : offset+8])
				nextHdr = raw[offset]
				offset += ipv6FragHdrBytes
				if fragOff != 0 {
					isNonInitialFrag = true
					goto doneExt
				}
			default:
				goto doneExt
			}
		}
	doneExt:
		ipHdr.HeaderLen = uint16(min(offset, 0xffff))
		p = proto.Proto(nextHdr)
		l4Start = offset

	default:
		return nil, false
	}

	l4 := raw[l4Start:l4End]

	var (
		srcPort  uint16
		dstPort  uint16
		payStart int
		payEnd   int
		hasTCP   bool
		tcpHdr   packet.TCPHeader
		hasICMP  bool
		icmpHdr  packet.ICMPHeader
	)

	if !isNonInitialFrag {
		switch p {
		case proto.UDP:
			if len(l4) >= udpHeaderLen {
				srcPort = binary.BigEndian.Uint16(l4[0:2])
				dstPort = binary.BigEndian.Uint16(l4[2:4])
				udpLen := int(binary.BigEndian.Uint16(l4[4:6]))
				end := len(l4)
				if udpLen >= udpHeaderLen && udpLen < end {
					end = udpLen
				}
				payStart = l4Start + udpHeaderLen
				payEnd = l4Start + end
			}
		case proto.TCP:
			if len(l4) >= tcpMinHeaderLen {
				srcPort = binary.BigEndian.Uint16(l4[0:2])
				dstPort = binary.BigEndian.Uint16(l4[2:4])
				dataOff := int(l4[12]>>4) * 4
				hasTCP = true
				tcpHdr = packet.TCPHeader{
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
						tcpHdr.MSS = parseTCPMSS(l4[tcpMinHeaderLen:dataOff])
					}
					payStart = l4Start + dataOff
					payEnd = l4End
				}
			}
		case proto.ICMP, proto.ICMPv6:
			if len(l4) >= icmpMinHeaderLen {
				hasICMP = true
				icmpHdr = packet.ICMPHeader{
					Type:     l4[0],
					Code:     l4[1],
					Checksum: binary.BigEndian.Uint16(l4[2:4]),
				}
				if len(l4) >= icmpEchoHdrLen && isICMPEcho(p, icmpHdr.Type) {
					icmpHdr.ID = binary.BigEndian.Uint16(l4[4:6])
					icmpHdr.Seq = binary.BigEndian.Uint16(l4[6:8])
				}
			}
			payStart = l4Start
			payEnd = l4End
		default:
			payStart = l4Start
			payEnd = l4End
		}
	} else {
		payStart = l4Start
		payEnd = l4End
	}

	if origLen < uint32(len(raw)) {
		origLen = uint32(len(raw))
	}

	// Copy the wire bytes once and sub-slice Payload from it with a capped
	// capacity so append(pkt.Payload, ...) cannot overwrite raw bytes.
	rawCopy := bytes.Clone(raw)
	var payload []byte
	if payStart < payEnd {
		payload = rawCopy[payStart:payEnd:payEnd]
	}

	capture := packet.CaptureMeta{
		Raw:         rawCopy,
		Timestamp:   ts,
		LinkType:    LinkTypeRaw,
		HasLinkType: true,
		OrigLen:     origLen,
	}

	// Allocate Packet + headers + CaptureMeta in a single slab (2 total allocs
	// per decoded packet: the slab and rawCopy).
	var pkt *packet.Packet
	switch {
	case hasTCP:
		s := &decodedTCPPacket{ip: ipHdr, tcp: tcpHdr, capture: capture}
		s.pkt.IP = &s.ip
		s.pkt.TCP = &s.tcp
		s.pkt.Capture = &s.capture
		pkt = &s.pkt
	case hasICMP:
		s := &decodedICMPPacket{ip: ipHdr, icmp: icmpHdr, capture: capture}
		s.pkt.IP = &s.ip
		s.pkt.ICMP = &s.icmp
		s.pkt.Capture = &s.capture
		pkt = &s.pkt
	default:
		s := &decodedIPPacket{ip: ipHdr, capture: capture}
		s.pkt.IP = &s.ip
		s.pkt.Capture = &s.capture
		pkt = &s.pkt
	}

	pkt.Src = netip.AddrPortFrom(srcIP, srcPort)
	pkt.Dst = netip.AddrPortFrom(dstIP, dstPort)
	pkt.Proto = p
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
	if pkt == nil {
		return nil, fmt.Errorf("nil packet")
	}
	if pkt.Capture != nil && isRawIP(pkt.Capture.Raw) {
		return pkt.Capture.Raw, nil
	}
	if pkt.Proto == proto.UDP && pkt.Src.IsValid() && pkt.Dst.IsValid() {
		return SynthesizeRawUDP(pkt.Src, pkt.Dst, pkt.Payload)
	}
	if isRawIP(pkt.Payload) {
		return pkt.Payload, nil
	}
	return nil, fmt.Errorf("packet does not contain raw IPv4/IPv6 bytes")
}

func isRawIP(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	switch b[0] >> 4 {
	case 4:
		if len(b) < ipv4MinHeaderLen {
			return false
		}
		ihl := int(b[0]&0x0f) * 4
		if ihl < ipv4MinHeaderLen || ihl > len(b) {
			return false
		}
		totLen := int(binary.BigEndian.Uint16(b[2:4]))
		return totLen >= ihl && totLen <= len(b)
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
