package netutil_test

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/internal/netutil"
)

func FuzzDecodeRawIP(f *testing.F) {
	// Valid IPv4 + UDP.
	if v4, err := netutil.SynthesizeRawUDP(
		netip.MustParseAddrPort("10.0.0.1:12345"),
		netip.MustParseAddrPort("10.0.0.2:53"),
		[]byte("hello"),
	); err == nil {
		f.Add(v4)
	}

	// Valid IPv6 + UDP.
	if v6, err := netutil.SynthesizeRawUDP(
		netip.MustParseAddrPort("[2001:db8::1]:40000"),
		netip.MustParseAddrPort("[2001:db8::2]:443"),
		[]byte("ipv6"),
	); err == nil {
		f.Add(v6)
	}

	// IPv4 + TCP with MSS option.
	v4TCP := make([]byte, 20+24+4)
	v4TCP[0] = 0x45
	binary.BigEndian.PutUint16(v4TCP[2:4], uint16(len(v4TCP)))
	v4TCP[8] = 64
	v4TCP[9] = 6 // TCP
	copy(v4TCP[12:16], []byte{192, 0, 2, 1})
	copy(v4TCP[16:20], []byte{192, 0, 2, 2})
	binary.BigEndian.PutUint16(v4TCP[20:22], 54321)
	binary.BigEndian.PutUint16(v4TCP[22:24], 443)
	v4TCP[32] = 6 << 4 // 24-byte TCP header
	v4TCP[33] = 0x02   // SYN
	copy(v4TCP[40:44], []byte{2, 4, 0x05, 0xb4})
	copy(v4TCP[44:], []byte("data"))
	f.Add(v4TCP)

	// IPv6 + Fragment extension header.
	v6Frag := make([]byte, 40+8+8)
	v6Frag[0] = 0x60
	binary.BigEndian.PutUint16(v6Frag[4:6], 16)
	v6Frag[6] = 44 // Fragment
	v6Frag[7] = 64
	v6Frag[40] = 17 // Next: UDP
	binary.BigEndian.PutUint16(v6Frag[42:44], 0x0001)
	f.Add(v6Frag)

	// IPv4 + ICMP echo.
	v4ICMP := make([]byte, 28)
	v4ICMP[0] = 0x45
	binary.BigEndian.PutUint16(v4ICMP[2:4], 28)
	v4ICMP[9] = 1
	v4ICMP[20] = 8 // Echo request
	f.Add(v4ICMP)

	// Edge cases.
	f.Add([]byte{})
	f.Add([]byte{0x45})
	f.Add([]byte{0x60, 0, 0, 0})

	ts := time.Unix(1700000000, 0)
	f.Fuzz(func(t *testing.T, data []byte) {
		pkt, ok := netutil.DecodeRawIP(data, uint32(len(data)), "eth0", ts)
		if !ok {
			return
		}
		if pkt == nil || pkt.IP == nil || pkt.Capture == nil {
			t.Fatalf("DecodeRawIP returned incomplete packet: %+v", pkt)
		}
		if pkt.Size < uint32(len(data)) {
			t.Fatalf("pkt.Size = %d < len(data) = %d", pkt.Size, len(data))
		}
		cp := pkt.Clone()
		if cp == nil || cp.IP == nil {
			t.Fatalf("Clone returned invalid packet: %+v", cp)
		}
		_, _ = netutil.ExtractRawIP(pkt)
	})
}
