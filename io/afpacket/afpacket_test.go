package afpacket

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func withSource(src packetSource) Option {
	return func(c *config) error {
		if src == nil {
			return fmt.Errorf("afpacket source must not be nil")
		}
		c.src = src
		return nil
	}
}

type mockPacket struct {
	data    []byte
	origLen uint32
	ifIndex int
	err     error
}

type mockSource struct {
	ch        chan mockPacket
	closed    chan struct{}
	closeOnce sync.Once
	wakeCh    chan struct{}
}

func newMockSource(pkts ...mockPacket) *mockSource {
	ch := make(chan mockPacket, len(pkts)+1)
	for _, p := range pkts {
		ch <- p
	}
	return &mockSource{
		ch:     ch,
		closed: make(chan struct{}),
		wakeCh: make(chan struct{}, 1),
	}
}

func (m *mockSource) readPacket(buf []byte) (int, uint32, int, error) {
	select {
	case <-m.closed:
		return 0, 0, 0, os.ErrClosed
	case <-m.wakeCh:
		return 0, 0, 0, os.ErrDeadlineExceeded
	case p, ok := <-m.ch:
		if !ok {
			return 0, 0, 0, io.EOF
		}
		if p.err != nil {
			return 0, 0, 0, p.err
		}
		n := copy(buf, p.data)
		orig := p.origLen
		if orig == 0 {
			orig = uint32(len(p.data))
		}
		return n, orig, p.ifIndex, nil
	}
}

func (m *mockSource) resetDeadline() {}

func (m *mockSource) wake() {
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

func (m *mockSource) Close() error {
	m.closeOnce.Do(func() {
		close(m.closed)
	})
	return nil
}

const (
	ipv4MinHeaderLen = 20
	ipv6HeaderLen    = 40
	udpHeaderLen     = 8
	tcpMinHeaderLen  = 20
	ipv6ExtHopByHop  = 0
)

func buildIPv4UDP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := udpHeaderLen + len(payload)
	totLen := ipv4MinHeaderLen + udpLen
	pkt := make([]byte, totLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totLen))
	pkt[8] = 64
	pkt[9] = byte(proto.UDP)
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])

	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], payload)
	return pkt
}

func buildIPv4TCP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	totLen := ipv4MinHeaderLen + tcpMinHeaderLen + len(payload)
	pkt := make([]byte, totLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totLen))
	pkt[8] = 64
	pkt[9] = byte(proto.TCP)
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])

	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	pkt[32] = 5 << 4 // data offset = 20 bytes
	copy(pkt[40:], payload)
	return pkt
}

func buildIPv4ICMP(srcIP, dstIP [4]byte, payload []byte) []byte {
	totLen := ipv4MinHeaderLen + len(payload)
	pkt := make([]byte, totLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totLen))
	pkt[8] = 64
	pkt[9] = byte(proto.ICMP)
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	copy(pkt[20:], payload)
	return pkt
}

func buildIPv6UDPWithHopByHop(srcIP, dstIP [16]byte, srcPort, dstPort uint16, payload []byte) []byte {
	extLen := 8
	udpLen := udpHeaderLen + len(payload)
	payloadLen := extLen + udpLen
	pkt := make([]byte, ipv6HeaderLen+payloadLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(payloadLen))
	pkt[6] = ipv6ExtHopByHop
	pkt[7] = 64
	copy(pkt[8:24], srcIP[:])
	copy(pkt[24:40], dstIP[:])

	// Hop-by-Hop extension header (8 bytes): nextHdr = UDP, hdrExtLen = 0.
	pkt[40] = byte(proto.UDP)
	pkt[41] = 0

	// UDP header + payload.
	udpOff := 48
	binary.BigEndian.PutUint16(pkt[udpOff:udpOff+2], srcPort)
	binary.BigEndian.PutUint16(pkt[udpOff+2:udpOff+4], dstPort)
	binary.BigEndian.PutUint16(pkt[udpOff+4:udpOff+6], uint16(udpLen))
	copy(pkt[udpOff+8:], payload)
	return pkt
}

func buildIPv6ICMPv6(srcIP, dstIP [16]byte, payload []byte) []byte {
	pkt := make([]byte, ipv6HeaderLen+len(payload))
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = byte(proto.ICMPv6)
	pkt[7] = 64
	copy(pkt[8:24], srcIP[:])
	copy(pkt[24:40], dstIP[:])
	copy(pkt[40:], payload)
	return pkt
}

func TestDecodeRawIP(t *testing.T) {
	ts := time.Date(2026, 12, 6, 10, 0, 0, 123000, time.UTC)

	t.Run("ipv4 udp", func(t *testing.T) {
		raw := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 51820, 51820, []byte("wg-data"))
		pkt, ok := netutil.DecodeRawIP(raw, uint32(len(raw)), "eth0", ts)
		if !ok {
			t.Fatal("expected decode to succeed")
		}
		if pkt.Proto != proto.UDP {
			t.Fatalf("Proto = %v; want udp", pkt.Proto)
		}
		if pkt.Src != netip.MustParseAddrPort("10.0.0.1:51820") {
			t.Fatalf("Src = %v", pkt.Src)
		}
		if pkt.Dst != netip.MustParseAddrPort("10.0.0.2:51820") {
			t.Fatalf("Dst = %v", pkt.Dst)
		}
		if string(pkt.Payload) != "wg-data" {
			t.Fatalf("Payload = %q; want %q", pkt.Payload, "wg-data")
		}
		if pkt.IngressIface != "eth0" {
			t.Fatalf("IngressIface = %q; want eth0", pkt.IngressIface)
		}
		if pkt.Size != uint32(len(raw)) {
			t.Fatalf("Size = %d; want %d", pkt.Size, len(raw))
		}
		gotRaw, ok := pkt.GetMeta(packet.MetaCaptureRaw)
		if !ok || !bytes.Equal(gotRaw.([]byte), raw) {
			t.Fatalf("MetaCaptureRaw mismatch")
		}
		gotTS, ok := pkt.GetMeta(packet.MetaCaptureTimestamp)
		if !ok || !gotTS.(time.Time).Equal(ts) {
			t.Fatalf("MetaCaptureTimestamp = %v; want %v", gotTS, ts)
		}
		gotLT, ok := pkt.GetMeta(packet.MetaCaptureLinkType)
		if !ok || gotLT.(uint32) != LinkTypeRaw {
			t.Fatalf("MetaCaptureLinkType = %v; want %d", gotLT, LinkTypeRaw)
		}
	})

	t.Run("ipv4 tcp", func(t *testing.T) {
		raw := buildIPv4TCP([4]byte{192, 168, 1, 10}, [4]byte{192, 168, 1, 20}, 44321, 443, []byte("GET /"))
		pkt, ok := netutil.DecodeRawIP(raw, uint32(len(raw)), "eth0", ts)
		if !ok {
			t.Fatal("expected decode to succeed")
		}
		if pkt.Proto != proto.TCP {
			t.Fatalf("Proto = %v; want tcp", pkt.Proto)
		}
		if pkt.Src != netip.MustParseAddrPort("192.168.1.10:44321") || pkt.Dst != netip.MustParseAddrPort("192.168.1.20:443") {
			t.Fatalf("unexpected endpoints: %v -> %v", pkt.Src, pkt.Dst)
		}
		if string(pkt.Payload) != "GET /" {
			t.Fatalf("Payload = %q; want %q", pkt.Payload, "GET /")
		}
	})

	t.Run("ipv4 icmp", func(t *testing.T) {
		icmpBody := []byte{8, 0, 0, 0, 0, 1, 0, 1, 'p', 'i', 'n', 'g'}
		raw := buildIPv4ICMP([4]byte{10, 100, 0, 1}, [4]byte{10, 100, 0, 2}, icmpBody)
		pkt, ok := netutil.DecodeRawIP(raw, uint32(len(raw)), "wg0", ts)
		if !ok {
			t.Fatal("expected decode to succeed")
		}
		if pkt.Proto != proto.ICMP {
			t.Fatalf("Proto = %v; want icmp", pkt.Proto)
		}
		if pkt.Src.Addr() != netip.MustParseAddr("10.100.0.1") || pkt.Src.Port() != 0 {
			t.Fatalf("Src = %v", pkt.Src)
		}
		if pkt.Dst.Addr() != netip.MustParseAddr("10.100.0.2") || pkt.Dst.Port() != 0 {
			t.Fatalf("Dst = %v", pkt.Dst)
		}
		if !bytes.Equal(pkt.Payload, icmpBody) {
			t.Fatalf("Payload mismatch")
		}
	})

	t.Run("ipv4 non-initial fragment skips l4 ports", func(t *testing.T) {
		raw := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 1111, 2222, []byte("frag"))
		binary.BigEndian.PutUint16(raw[6:8], 5) // fragment offset = 5 (40 bytes)
		pkt, ok := netutil.DecodeRawIP(raw, uint32(len(raw)), "eth0", ts)
		if !ok {
			t.Fatal("expected decode to succeed")
		}
		if pkt.Src.Port() != 0 || pkt.Dst.Port() != 0 {
			t.Fatalf("expected zero ports for non-initial fragment, got %d -> %d", pkt.Src.Port(), pkt.Dst.Port())
		}
	})

	t.Run("ipv6 hop-by-hop udp", func(t *testing.T) {
		src := netip.MustParseAddr("2001:db8::1").As16()
		dst := netip.MustParseAddr("2001:db8::2").As16()
		raw := buildIPv6UDPWithHopByHop(src, dst, 5000, 6000, []byte("v6-udp"))
		pkt, ok := netutil.DecodeRawIP(raw, uint32(len(raw)), "eth1", ts)
		if !ok {
			t.Fatal("expected decode to succeed")
		}
		if pkt.Proto != proto.UDP {
			t.Fatalf("Proto = %v; want udp", pkt.Proto)
		}
		if pkt.Src != netip.MustParseAddrPort("[2001:db8::1]:5000") || pkt.Dst != netip.MustParseAddrPort("[2001:db8::2]:6000") {
			t.Fatalf("unexpected endpoints: %v -> %v", pkt.Src, pkt.Dst)
		}
		if string(pkt.Payload) != "v6-udp" {
			t.Fatalf("Payload = %q; want v6-udp", pkt.Payload)
		}
	})

	t.Run("ipv6 icmpv6", func(t *testing.T) {
		src := netip.MustParseAddr("fd00::1").As16()
		dst := netip.MustParseAddr("fd00::2").As16()
		body := []byte{128, 0, 0, 0, 0, 1, 0, 1}
		raw := buildIPv6ICMPv6(src, dst, body)
		pkt, ok := netutil.DecodeRawIP(raw, uint32(len(raw)), "wg0", ts)
		if !ok {
			t.Fatal("expected decode to succeed")
		}
		if pkt.Proto != proto.ICMPv6 {
			t.Fatalf("Proto = %v; want icmpv6", pkt.Proto)
		}
		if !bytes.Equal(pkt.Payload, body) {
			t.Fatalf("Payload mismatch")
		}
	})

	t.Run("truncated origLen preserved", func(t *testing.T) {
		raw := buildIPv4UDP([4]byte{1, 1, 1, 1}, [4]byte{2, 2, 2, 2}, 100, 200, []byte("abcdef"))
		pkt, ok := netutil.DecodeRawIP(raw[:28], uint32(len(raw)), "eth0", ts)
		if !ok {
			t.Fatal("expected decode to succeed")
		}
		if pkt.Size != uint32(len(raw)) {
			t.Fatalf("Size = %d; want %d", pkt.Size, len(raw))
		}
		gotOrig, _ := pkt.GetMeta(packet.MetaCaptureOrigLen)
		if gotOrig.(uint32) != uint32(len(raw)) {
			t.Fatalf("MetaCaptureOrigLen = %v; want %d", gotOrig, len(raw))
		}
	})

	t.Run("invalid and non-ip packets skipped", func(t *testing.T) {
		cases := [][]byte{
			nil,
			{},
			{0x00, 0x01, 0x02},                  // non-IP version 0
			{0x45, 0x00, 0x00, 0x10},            // truncated IPv4
			{0x43, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // IHL < 5
			{0x60, 0x00, 0x00, 0x00},            // truncated IPv6
		}
		for i, c := range cases {
			if pkt, ok := netutil.DecodeRawIP(c, uint32(len(c)), "any", ts); ok || pkt != nil {
				t.Errorf("case %d: expected skip, got %+v", i, pkt)
			}
		}
	})
}

func TestCaptureOptionsValidation(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Error("expected error for nil option")
	}
	if _, err := New(WithName("")); err == nil {
		t.Error("expected error for empty name")
	}
	if _, err := New(WithInterface("")); err == nil {
		t.Error("expected error for empty interface")
	}
	if _, err := New(WithSnapLen(0)); err == nil {
		t.Error("expected error for non-positive snaplen")
	}
	if _, err := New(WithMaxPackets(-1)); err == nil {
		t.Error("expected error for negative max_packets")
	}
	if _, err := New(withSource(nil)); err == nil {
		t.Error("expected error for nil source")
	}
}

func TestCaptureRunAndMaxPackets(t *testing.T) {
	p1 := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 1000, 51820, []byte("one"))
	p2 := buildIPv4UDP([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 51820, 1000, []byte("two"))
	p3 := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 1000, 51820, []byte("three"))

	src := newMockSource(
		mockPacket{data: []byte{0x00, 0x01}}, // non-IP, should be skipped
		mockPacket{data: p1},
		mockPacket{data: p2},
		mockPacket{data: p3},
	)

	capIn, err := New(
		WithName("wg-cap"),
		WithInterface("wg0"),
		WithSnapLen(1500),
		WithMaxPackets(2),
		withSource(src),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = capIn.Close() }()

	if capIn.Name() != "wg-cap" || capIn.Interface() != "wg0" || capIn.SnapLen() != 1500 {
		t.Fatalf("unexpected getters: name=%q iface=%q snap=%d", capIn.Name(), capIn.Interface(), capIn.SnapLen())
	}

	if err := capIn.Run(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil emit")
	}

	var got []*packet.Packet
	if err := capIn.Run(context.Background(), func(_ context.Context, pkt *packet.Packet) error {
		got = append(got, pkt)
		return nil
	}); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if len(got) != 2 {
		t.Fatalf("captured %d packets; want 2", len(got))
	}
	if string(got[0].Payload) != "one" || string(got[1].Payload) != "two" {
		t.Fatalf("unexpected payloads: %q, %q", got[0].Payload, got[1].Payload)
	}
	if got[0].IngressIface != "wg0" {
		t.Fatalf("IngressIface = %q; want wg0", got[0].IngressIface)
	}
}

func TestCaptureRunCancellationAndFatalError(t *testing.T) {
	t.Run("cancel wakes blocked reader", func(t *testing.T) {
		src := newMockSource()
		capIn, err := New(withSource(src))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = capIn.Close() }()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- capIn.Run(ctx, func(_ context.Context, _ *packet.Packet) error { return nil })
		}()

		time.Sleep(15 * time.Millisecond)
		cancel()

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Run returned error on cancel: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("Run did not exit after cancel")
		}
	})

	t.Run("fatal socket error propagates", func(t *testing.T) {
		boom := errors.New("socket broken")
		src := newMockSource(mockPacket{err: boom})
		capIn, err := New(withSource(src))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = capIn.Close() }()

		err = capIn.Run(context.Background(), func(_ context.Context, _ *packet.Packet) error { return nil })
		if !errors.Is(err, boom) {
			t.Fatalf("Run error = %v; want %v", err, boom)
		}
	})

	t.Run("close is idempotent", func(t *testing.T) {
		src := newMockSource()
		capIn, err := New(withSource(src))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := capIn.Close(); err != nil {
			t.Fatalf("first Close: %v", err)
		}
		if err := capIn.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
	})
}

func TestCaptureIfaceCacheBoundsAndExpiry(t *testing.T) {
	capIn, err := New(withSource(newMockSource()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = capIn.Close() }()

	// Pre-populate beyond maxIfaceCacheEntries with expired entries; resolving
	// loopback (ifindex 1) must evict stale entries and stay within bounds.
	past := time.Now().Add(-time.Minute)
	capIn.ifaceCacheMu.Lock()
	for i := 1000; i < 1000+maxIfaceCacheEntries; i++ {
		capIn.ifaceCache[i] = ifaceCacheEntry{name: "stale", expiresAt: past}
	}
	capIn.ifaceCacheMu.Unlock()

	_ = capIn.resolveIface(1)

	capIn.ifaceCacheMu.Lock()
	n := len(capIn.ifaceCache)
	capIn.ifaceCacheMu.Unlock()
	if n > maxIfaceCacheEntries {
		t.Fatalf("ifaceCache size = %d; exceeded max %d", n, maxIfaceCacheEntries)
	}
	if n > 1 {
		t.Fatalf("expected stale ifaceCache entries to be purged, got %d remaining", n)
	}
}
