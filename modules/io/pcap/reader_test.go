package pcap

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func TestReaderConfigValidation(t *testing.T) {
	if _, err := NewReader(ReaderConfig{}); err == nil {
		t.Fatal("expected error when neither Path nor Reader is set")
	}
	if _, err := NewReader(ReaderConfig{Path: "/tmp/a.pcap", Reader: bytes.NewReader(nil)}); err == nil {
		t.Fatal("expected error when both Path and Reader are set")
	}
	if _, err := NewReader(ReaderConfig{Reader: bytes.NewReader(nil), MaxPackets: -1}); err == nil {
		t.Fatal("expected error for negative MaxPackets")
	}
	if _, err := NewReader(ReaderConfig{Reader: bytes.NewReader([]byte{0x01, 0x02, 0x03, 0x04})}); err == nil {
		t.Fatal("expected error for truncated global header")
	}
	badMagic := make([]byte, globalHeaderSize)
	if _, err := NewReader(ReaderConfig{Reader: bytes.NewReader(badMagic)}); err == nil {
		t.Fatal("expected error for invalid pcap magic")
	}
}

func TestReaderWriterRoundTripRawIP(t *testing.T) {
	pcapPath := filepath.Join(t.TempDir(), "roundtrip.pcap")
	w, err := New(Config{Path: pcapPath, LinkType: LinkTypeRaw, Sync: true})
	if err != nil {
		t.Fatalf("New Writer: %v", err)
	}

	t1 := time.Unix(1700000100, 250_000_000)
	t2 := time.Unix(1700000101, 500_000_000)
	p1 := &packet.Packet{
		Proto:   proto.UDP,
		Src:     netip.MustParseAddrPort("10.0.0.1:12345"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:53"),
		Payload: []byte("dns-query"),
		Capture: &packet.CaptureMeta{Timestamp: t1},
	}
	p2 := &packet.Packet{
		Proto:   proto.UDP,
		Src:     netip.MustParseAddrPort("[fd00::1]:54321"),
		Dst:     netip.MustParseAddrPort("[fd00::2]:9000"),
		Payload: []byte("ipv6-msg"),
		Capture: &packet.CaptureMeta{Timestamp: t2},
	}

	if err := w.Write(context.Background(), p1); err != nil {
		t.Fatalf("Write p1: %v", err)
	}
	if err := w.Write(context.Background(), p2); err != nil {
		t.Fatalf("Write p2: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Writer Close: %v", err)
	}

	r, err := NewReader(ReaderConfig{Name: "replay", Path: pcapPath})
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	defer func() { _ = r.Close() }()

	if r.Name() != "replay" || r.Path() != pcapPath || r.LinkType() != LinkTypeRaw || r.SnapLen() != defaultSnapLen {
		t.Fatalf("unexpected reader attrs: name=%q path=%q lt=%d snap=%d", r.Name(), r.Path(), r.LinkType(), r.SnapLen())
	}
	if msg, attrs := r.Status(); msg == "" || len(attrs) == 0 {
		t.Fatalf("unexpected Status: (%q, %v)", msg, attrs)
	}

	var got []*packet.Packet
	if err := r.Run(context.Background(), func(_ context.Context, pkt *packet.Packet) error {
		got = append(got, pkt)
		return nil
	}); err != nil {
		t.Fatalf("Reader.Run: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("emitted %d packets; want 2", len(got))
	}

	if got[0].Proto != proto.UDP || got[0].Src != p1.Src || got[0].Dst != p1.Dst || string(got[0].Payload) != "dns-query" {
		t.Fatalf("pkt[0] mismatch: %+v", got[0])
	}
	if got[0].Capture == nil || !got[0].Capture.Timestamp.Equal(t1) {
		t.Fatalf("pkt[0] timestamp = %+v; want %v", got[0].Capture, t1)
	}
	if got[1].Proto != proto.UDP || got[1].Src != p2.Src || got[1].Dst != p2.Dst || string(got[1].Payload) != "ipv6-msg" {
		t.Fatalf("pkt[1] mismatch: %+v", got[1])
	}
	if got[1].Capture == nil || !got[1].Capture.Timestamp.Equal(t2) {
		t.Fatalf("pkt[1] timestamp = %+v; want %v", got[1].Capture, t2)
	}

	// Idempotent Close.
	if err := r.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func buildCustomPcap(t *testing.T, order binary.ByteOrder, magic, linkType uint32, frames [][]byte, tsList []time.Time, nano bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	var gh [globalHeaderSize]byte
	order.PutUint32(gh[0:4], magic)
	order.PutUint16(gh[4:6], pcapVersionMajor)
	order.PutUint16(gh[6:8], pcapVersionMinor)
	order.PutUint32(gh[16:20], 65535)
	order.PutUint32(gh[20:24], linkType)
	buf.Write(gh[:])

	for i, frame := range frames {
		var ph [packetHeaderSize]byte
		ts := tsList[i]
		order.PutUint32(ph[0:4], uint32(ts.Unix()))
		if nano {
			order.PutUint32(ph[4:8], uint32(ts.Nanosecond()))
		} else {
			order.PutUint32(ph[4:8], uint32(ts.Nanosecond()/1000))
		}
		order.PutUint32(ph[8:12], uint32(len(frame)))
		order.PutUint32(ph[12:16], uint32(len(frame)))
		buf.Write(ph[:])
		buf.Write(frame)
	}
	return buf.Bytes()
}

func TestReaderEthernetVLANLinuxSLLBigEndianAndNanosec(t *testing.T) {
	rawIP, err := netutil.SynthesizeRawUDP(
		netip.MustParseAddrPort("192.168.1.10:4000"),
		netip.MustParseAddrPort("192.168.1.20:8000"),
		[]byte("encap"),
	)
	if err != nil {
		t.Fatalf("SynthesizeRawUDP: %v", err)
	}

	// Ethernet + 802.1Q VLAN tag + IPv4 UDP.
	ethFrame := make([]byte, 14+4+len(rawIP))
	binary.BigEndian.PutUint16(ethFrame[12:14], ethTypeVLAN)
	binary.BigEndian.PutUint16(ethFrame[14:16], 100) // VLAN ID 100
	binary.BigEndian.PutUint16(ethFrame[16:18], ethTypeIPv4)
	copy(ethFrame[18:], rawIP)

	ts := time.Unix(1700000500, 123_456_789)
	ethPcap := buildCustomPcap(t, binary.BigEndian, pcapMagicNanosec, LinkTypeEthernet, [][]byte{ethFrame}, []time.Time{ts}, true)

	rEth, err := NewReader(ReaderConfig{Reader: bytes.NewReader(ethPcap)})
	if err != nil {
		t.Fatalf("NewReader eth: %v", err)
	}
	var ethGot []*packet.Packet
	if err := rEth.Run(context.Background(), func(_ context.Context, pkt *packet.Packet) error {
		ethGot = append(ethGot, pkt)
		return nil
	}); err != nil {
		t.Fatalf("Run eth: %v", err)
	}
	if len(ethGot) != 1 || string(ethGot[0].Payload) != "encap" || ethGot[0].Dst.Port() != 8000 {
		t.Fatalf("unexpected eth packet: %+v", ethGot)
	}
	if ethGot[0].Capture == nil || !ethGot[0].Capture.Timestamp.Equal(ts) {
		t.Fatalf("nanosec timestamp = %+v; want %v", ethGot[0].Capture, ts)
	}
	if !ethGot[0].Capture.HasLinkType || ethGot[0].Capture.LinkType != LinkTypeEthernet {
		t.Fatalf("link_type = %+v; want %d", ethGot[0].Capture, LinkTypeEthernet)
	}

	// Linux SLL (tcpdump -i any) + IPv4 UDP.
	sllFrame := make([]byte, linuxSLLHeaderLen+len(rawIP))
	binary.BigEndian.PutUint16(sllFrame[14:16], ethTypeIPv4)
	copy(sllFrame[linuxSLLHeaderLen:], rawIP)
	sllPcap := buildCustomPcap(t, binary.LittleEndian, pcapMagicMicrosec, LinkTypeLinuxSLL, [][]byte{sllFrame}, []time.Time{ts}, false)

	rSLL, err := NewReader(ReaderConfig{Reader: bytes.NewReader(sllPcap)})
	if err != nil {
		t.Fatalf("NewReader sll: %v", err)
	}
	var sllGot []*packet.Packet
	if err := rSLL.Run(context.Background(), func(_ context.Context, pkt *packet.Packet) error {
		sllGot = append(sllGot, pkt)
		return nil
	}); err != nil {
		t.Fatalf("Run sll: %v", err)
	}
	if len(sllGot) != 1 || string(sllGot[0].Payload) != "encap" {
		t.Fatalf("unexpected sll packet: %+v", sllGot)
	}
}

func TestReaderMaxPacketsRealtimeAndErrors(t *testing.T) {
	rawIP, err := netutil.SynthesizeRawUDP(
		netip.MustParseAddrPort("10.0.0.1:1000"),
		netip.MustParseAddrPort("10.0.0.2:2000"),
		[]byte("hi"),
	)
	if err != nil {
		t.Fatalf("SynthesizeRawUDP: %v", err)
	}

	t0 := time.Unix(1700000000, 0)
	t1 := t0.Add(25 * time.Millisecond)
	t2 := t1.Add(25 * time.Millisecond)
	data := buildCustomPcap(t, binary.LittleEndian, pcapMagicMicrosec, LinkTypeRaw,
		[][]byte{rawIP, rawIP, rawIP}, []time.Time{t0, t1, t2}, false)

	// MaxPackets cap stops early.
	rCap, err := NewReader(ReaderConfig{Reader: bytes.NewReader(data), MaxPackets: 2})
	if err != nil {
		t.Fatalf("NewReader cap: %v", err)
	}
	count := 0
	if err := rCap.Run(context.Background(), func(_ context.Context, _ *packet.Packet) error {
		count++
		return nil
	}); err != nil {
		t.Fatalf("Run cap: %v", err)
	}
	if count != 2 {
		t.Fatalf("emitted %d; want 2", count)
	}

	// Realtime pacing honors inter-packet delta.
	rRT, err := NewReader(ReaderConfig{Reader: bytes.NewReader(data), MaxPackets: 2, Realtime: true})
	if err != nil {
		t.Fatalf("NewReader realtime: %v", err)
	}
	start := time.Now()
	if err := rRT.Run(context.Background(), func(_ context.Context, _ *packet.Packet) error {
		return nil
	}); err != nil {
		t.Fatalf("Run realtime: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Fatalf("realtime replay finished too fast (%v); expected >= 20ms", elapsed)
	}

	// Truncated packet record returns an error.
	truncated := data[:len(data)-5]
	rTrunc, err := NewReader(ReaderConfig{Reader: bytes.NewReader(truncated)})
	if err != nil {
		t.Fatalf("NewReader trunc: %v", err)
	}
	if err := rTrunc.Run(context.Background(), func(_ context.Context, _ *packet.Packet) error { return nil }); err == nil {
		t.Fatal("expected error for truncated packet record")
	}

	// Nil emit returns an error.
	if err := rCap.Run(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil emit")
	}
}

func TestReaderUnblocksBlockingStreamOnCancel(t *testing.T) {
	rawIP, err := netutil.SynthesizeRawUDP(
		netip.MustParseAddrPort("10.0.0.1:1000"),
		netip.MustParseAddrPort("10.0.0.2:2000"),
		[]byte("streamed"),
	)
	if err != nil {
		t.Fatalf("SynthesizeRawUDP: %v", err)
	}
	streamBytes := buildCustomPcap(t, binary.LittleEndian, pcapMagicMicrosec, LinkTypeRaw,
		[][]byte{rawIP}, []time.Time{time.Unix(1700000000, 0)}, false)

	// net.Pipe blocks reads indefinitely without EOF and supports SetReadDeadline.
	rdConn, wrConn := net.Pipe()
	defer func() { _ = rdConn.Close() }()
	defer func() { _ = wrConn.Close() }()

	go func() {
		_, _ = wrConn.Write(streamBytes)
	}()

	r, err := NewReader(ReaderConfig{Name: "pipe-reader", Reader: rdConn})
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gotPkt := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- r.Run(ctx, func(_ context.Context, pkt *packet.Packet) error {
			gotPkt <- string(pkt.Payload)
			return nil
		})
	}()

	select {
	case payload := <-gotPkt:
		if payload != "streamed" {
			t.Fatalf("payload = %q; want streamed", payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for streamed packet")
	}

	// Reader is now blocked waiting for the next packet header; canceling ctx
	// must wake SetReadDeadline and return cleanly without closing wrConn.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Reader.Run returned error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Reader.Run hung after ctx cancellation on blocking stream")
	}
}
