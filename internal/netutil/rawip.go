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

	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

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

// RawIPLoopConfig configures RunRawIPLoop for raw L3 packet inputs (io/afpacket,
// io/tun).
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
func RunRawIPLoop(ctx context.Context, emit module.EmitFunc, cfg RawIPLoopConfig) error {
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

	ipv6ExtHopByHop  = 0
	ipv6ExtRouting   = 43
	ipv6ExtFragment  = 44
	ipv6ExtAuth      = 51
	ipv6ExtDestOpts  = 60
	ipv6FragHdrBytes = 8
)

// DecodeRawIP parses a raw IPv4 or IPv6 packet (no link-layer header) into a
// darkoob Packet, preserving raw bytes and capture metadata in Packet.Meta.
// Non-IP or malformed packets return (nil, false).
func DecodeRawIP(raw []byte, origLen uint32, iface string, ts time.Time) (*packet.Packet, bool) {
	if len(raw) == 0 {
		return nil, false
	}

	var (
		srcIP            netip.Addr
		dstIP            netip.Addr
		p                proto.Proto
		l4               []byte
		isNonInitialFrag bool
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
		l4End := len(raw)
		if totLen >= ihl && totLen < l4End {
			l4End = totLen
		}
		fragField := binary.BigEndian.Uint16(raw[6:8])
		isNonInitialFrag = (fragField & 0x1fff) != 0

		srcIP = netip.AddrFrom4([4]byte(raw[12:16]))
		dstIP = netip.AddrFrom4([4]byte(raw[16:20]))
		p = proto.Proto(raw[9])
		l4 = raw[ihl:l4End]

	case 6:
		if len(raw) < ipv6HeaderLen {
			return nil, false
		}
		payloadLen := int(binary.BigEndian.Uint16(raw[4:6]))
		l4End := len(raw)
		if (payloadLen > 0 || raw[6] != ipv6ExtHopByHop) && ipv6HeaderLen+payloadLen < l4End {
			l4End = ipv6HeaderLen + payloadLen
		}
		srcIP = netip.AddrFrom16([16]byte(raw[8:24]))
		dstIP = netip.AddrFrom16([16]byte(raw[24:40]))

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
				fragOff := binary.BigEndian.Uint16(raw[offset+2:offset+4]) >> 3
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
		p = proto.Proto(nextHdr)
		l4 = raw[offset:l4End]

	default:
		return nil, false
	}

	var (
		srcPort uint16
		dstPort uint16
		payload []byte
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
				payload = l4[udpHeaderLen:end]
			}
		case proto.TCP:
			if len(l4) >= tcpMinHeaderLen {
				srcPort = binary.BigEndian.Uint16(l4[0:2])
				dstPort = binary.BigEndian.Uint16(l4[2:4])
				dataOff := int(l4[12]>>4) * 4
				if dataOff >= tcpMinHeaderLen && dataOff <= len(l4) {
					payload = l4[dataOff:]
				}
			}
		default:
			payload = l4
		}
	} else {
		payload = l4
	}

	if origLen < uint32(len(raw)) {
		origLen = uint32(len(raw))
	}

	return &packet.Packet{
		Src:          netip.AddrPortFrom(srcIP, srcPort),
		Dst:          netip.AddrPortFrom(dstIP, dstPort),
		Proto:        p,
		Payload:      bytes.Clone(payload),
		Size:         origLen,
		IngressIface: iface,
		Meta: map[string]any{
			packet.MetaCaptureRaw:       bytes.Clone(raw),
			packet.MetaCaptureTimestamp: ts,
			packet.MetaCaptureLinkType:  LinkTypeRaw,
			packet.MetaCaptureOrigLen:   origLen,
		},
	}, true
}

// ExtractRawIP extracts a raw IPv4 or IPv6 packet from pkt, preferring
// Packet.Meta[packet.MetaCaptureRaw], synthesizing a Raw IPv4/IPv6 + UDP frame
// when pkt is a decoded UDP packet with valid endpoints, and otherwise falling
// back to pkt.Payload when it contains a valid IPv4/IPv6 header.
func ExtractRawIP(pkt *packet.Packet) ([]byte, error) {
	if pkt == nil {
		return nil, fmt.Errorf("nil packet")
	}
	if rawVal, ok := pkt.GetMeta(packet.MetaCaptureRaw); ok {
		if raw, ok := rawVal.([]byte); ok && isRawIP(raw) {
			return raw, nil
		}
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
