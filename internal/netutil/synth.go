package netutil

import (
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"

	"github.com/mazdakn/darkoob/net/proto"
)

// SynthesizeRawUDP builds a valid Raw IPv4 or IPv6 + UDP packet so L4 UDP
// packets (or mutated L3 UDP packets whose MetaCaptureRaw was invalidated) can
// be emitted to Raw IP sinks such as io/pcap, io/tun, or io/wireguard.
func SynthesizeRawUDP(src, dst netip.AddrPort, payload []byte) ([]byte, error) {
	srcIP := src.Addr().Unmap()
	dstIP := dst.Addr().Unmap()

	if srcIP.Is4() && dstIP.Is4() {
		udpLen := udpHeaderLen + len(payload)
		totLen := ipv4MinHeaderLen + udpLen
		if totLen > math.MaxUint16 {
			return nil, fmt.Errorf("ipv4 udp packet too large (%d bytes)", totLen)
		}

		pkt := make([]byte, totLen)
		pkt[0] = 0x45 // IPv4, IHL=5 (20 bytes)
		binary.BigEndian.PutUint16(pkt[2:4], uint16(totLen))
		pkt[8] = 64 // TTL
		pkt[9] = byte(proto.UDP)
		s4 := srcIP.As4()
		d4 := dstIP.As4()
		copy(pkt[12:16], s4[:])
		copy(pkt[16:20], d4[:])
		binary.BigEndian.PutUint16(pkt[10:12], IPv4Checksum(pkt[:ipv4MinHeaderLen]))

		binary.BigEndian.PutUint16(pkt[20:22], src.Port())
		binary.BigEndian.PutUint16(pkt[22:24], dst.Port())
		binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
		// UDP checksum 0 is optional/valid for IPv4 (RFC 768).
		copy(pkt[28:], payload)
		return pkt, nil
	}

	if srcIP.Is6() && dstIP.Is6() {
		udpLen := udpHeaderLen + len(payload)
		if udpLen > math.MaxUint16 {
			return nil, fmt.Errorf("ipv6 udp packet too large (%d bytes)", udpLen)
		}

		pkt := make([]byte, ipv6HeaderLen+udpLen)
		pkt[0] = 0x60 // IPv6
		binary.BigEndian.PutUint16(pkt[4:6], uint16(udpLen))
		pkt[6] = byte(proto.UDP)
		pkt[7] = 64 // Hop limit
		s16 := srcIP.As16()
		d16 := dstIP.As16()
		copy(pkt[8:24], s16[:])
		copy(pkt[24:40], d16[:])

		udp := pkt[ipv6HeaderLen:]
		binary.BigEndian.PutUint16(udp[0:2], src.Port())
		binary.BigEndian.PutUint16(udp[2:4], dst.Port())
		binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
		copy(udp[8:], payload)
		binary.BigEndian.PutUint16(udp[6:8], ipv6UDPChecksum(s16[:], d16[:], udp))
		return pkt, nil
	}

	return nil, fmt.Errorf("mismatched IP families: src=%s dst=%s", srcIP, dstIP)
}

// IPv4Checksum computes the RFC 1071 one's-complement header checksum.
func IPv4Checksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	if len(hdr)%2 == 1 {
		sum += uint32(hdr[len(hdr)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func ipv6UDPChecksum(src, dst, udp []byte) uint16 {
	var sum uint32
	addBytes := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}

	addBytes(src)
	addBytes(dst)
	// Pseudo-header upper-layer length (32-bit) + next header (UDP=17).
	sum += uint32(len(udp)) >> 16
	sum += uint32(len(udp)) & 0xffff
	sum += uint32(proto.UDP)
	addBytes(udp)

	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	csum := ^uint16(sum)
	if csum == 0 {
		return 0xffff
	}
	return csum
}
