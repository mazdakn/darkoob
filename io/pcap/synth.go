package pcap

import (
	"net/netip"

	"github.com/mazdakn/darkoob/internal/netutil"
)

func synthesizeRawUDP(src, dst netip.AddrPort, payload []byte) ([]byte, error) {
	return netutil.SynthesizeRawUDP(src, dst, payload)
}

func ipv4Checksum(hdr []byte) uint16 {
	return netutil.IPv4Checksum(hdr)
}
