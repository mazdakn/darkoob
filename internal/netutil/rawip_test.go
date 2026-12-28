package netutil_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

func buildIPv4UDP(src, dst [4]byte, sport, dport uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totLen := 20 + udpLen
	b := make([]byte, totLen)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(totLen))
	b[8] = 64
	b[9] = byte(proto.UDP)
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	binary.BigEndian.PutUint16(b[20:22], sport)
	binary.BigEndian.PutUint16(b[22:24], dport)
	binary.BigEndian.PutUint16(b[24:26], uint16(udpLen))
	copy(b[28:], payload)
	return b
}

func buildIPv4TCP(src, dst [4]byte, sport, dport uint16, payload []byte) []byte {
	totLen := 40 + len(payload)
	b := make([]byte, totLen)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(totLen))
	b[8] = 64
	b[9] = byte(proto.TCP)
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	binary.BigEndian.PutUint16(b[20:22], sport)
	binary.BigEndian.PutUint16(b[22:24], dport)
	b[32] = 5 << 4
	copy(b[40:], payload)
	return b
}

func buildIPv6WithExtHeaders(src, dst [16]byte, sport, dport uint16, payload []byte) []byte {
	// Hop-by-Hop (8 bytes) -> Fragment (8 bytes, offset 0) -> UDP
	udpLen := 8 + len(payload)
	payloadLen := 16 + udpLen
	b := make([]byte, 40+payloadLen)
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], uint16(payloadLen))
	b[6] = 0 // Hop-by-Hop
	b[7] = 64
	copy(b[8:24], src[:])
	copy(b[24:40], dst[:])

	// Hop-by-Hop: next=44 (Fragment), hdrExtLen=0 (8 bytes)
	b[40] = 44
	// Fragment: next=17 (UDP), fragOff=0
	b[48] = byte(proto.UDP)

	udpOff := 56
	binary.BigEndian.PutUint16(b[udpOff:udpOff+2], sport)
	binary.BigEndian.PutUint16(b[udpOff+2:udpOff+4], dport)
	binary.BigEndian.PutUint16(b[udpOff+4:udpOff+6], uint16(udpLen))
	copy(b[udpOff+8:], payload)
	return b
}

func TestDecodeRawIPv4(t *testing.T) {
	ts := time.Unix(1700000000, 123000)

	t.Run("UDP", func(t *testing.T) {
		raw := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 51820, 51820, []byte("hello"))
		pkt, ok := netutil.DecodeRawIP(raw, uint32(len(raw)+10), "eth0", ts)
		if !ok {
			t.Fatal("DecodeRawIP returned false")
		}
		if pkt.Src != netip.MustParseAddrPort("10.0.0.1:51820") ||
			pkt.Dst != netip.MustParseAddrPort("10.0.0.2:51820") ||
			pkt.Proto != proto.UDP ||
			string(pkt.Payload) != "hello" ||
			pkt.IngressIface != "eth0" ||
			pkt.Size != uint32(len(raw)+10) {
			t.Fatalf("unexpected decoded UDP packet: %+v", pkt)
		}
		if pkt.Capture == nil || !pkt.Capture.HasLinkType || pkt.Capture.LinkType != netutil.LinkTypeRaw {
			t.Fatalf("unexpected capture link type: %+v", pkt.Capture)
		}
	})

	t.Run("TCP", func(t *testing.T) {
		raw := buildIPv4TCP([4]byte{192, 168, 1, 10}, [4]byte{192, 168, 1, 20}, 443, 55000, []byte("tls"))
		pkt, ok := netutil.DecodeRawIP(raw, 0, "wg0", ts)
		if !ok {
			t.Fatal("DecodeRawIP returned false")
		}
		if pkt.Proto != proto.TCP || pkt.Src.Port() != 443 || pkt.Dst.Port() != 55000 || string(pkt.Payload) != "tls" {
			t.Fatalf("unexpected decoded TCP packet: %+v", pkt)
		}
		if pkt.Size != uint32(len(raw)) {
			t.Fatalf("expected origLen clamped to len(raw)=%d, got %d", len(raw), pkt.Size)
		}
	})

	t.Run("NonInitialFragment", func(t *testing.T) {
		raw := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 1111, 2222, []byte("frag"))
		binary.BigEndian.PutUint16(raw[6:8], 8) // fragment offset != 0
		pkt, ok := netutil.DecodeRawIP(raw, uint32(len(raw)), "eth0", ts)
		if !ok {
			t.Fatal("DecodeRawIP returned false")
		}
		if pkt.Src.Port() != 0 || pkt.Dst.Port() != 0 {
			t.Fatalf("expected zero ports on non-initial fragment, got %v -> %v", pkt.Src, pkt.Dst)
		}
	})

	t.Run("ICMP", func(t *testing.T) {
		raw := make([]byte, 28)
		raw[0] = 0x45
		binary.BigEndian.PutUint16(raw[2:4], 28)
		raw[9] = byte(proto.ICMP)
		copy(raw[12:16], []byte{10, 1, 0, 1})
		copy(raw[16:20], []byte{10, 1, 0, 2})
		raw[20] = 8 // echo request
		pkt, ok := netutil.DecodeRawIP(raw, 28, "wg0", ts)
		if !ok || pkt.Proto != proto.ICMP || len(pkt.Payload) != 8 {
			t.Fatalf("unexpected ICMP packet: ok=%v pkt=%+v", ok, pkt)
		}
	})
}

func TestDecodeRawIPv6(t *testing.T) {
	src := [16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	dst := [16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	raw := buildIPv6WithExtHeaders(src, dst, 1234, 5678, []byte("v6-data"))

	pkt, ok := netutil.DecodeRawIP(raw, uint32(len(raw)), "tun0", time.Now())
	if !ok {
		t.Fatal("DecodeRawIP IPv6 returned false")
	}
	if pkt.Proto != proto.UDP || pkt.Src.Port() != 1234 || pkt.Dst.Port() != 5678 || string(pkt.Payload) != "v6-data" {
		t.Fatalf("unexpected IPv6 packet: %+v", pkt)
	}

	// Non-initial IPv6 fragment whose Next Header is an extension header (e.g.
	// DestOpts=60) must NOT parse fragment payload bytes as extension headers.
	fragPayload := []byte{17, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 'x', 'y'}
	frag := make([]byte, 40+8+len(fragPayload))
	frag[0] = 0x60
	binary.BigEndian.PutUint16(frag[4:6], uint16(8+len(fragPayload)))
	frag[6] = 44 // Fragment header
	copy(frag[8:24], src[:])
	copy(frag[24:40], dst[:])
	frag[40] = 60                            // Next Header = DestOpts
	binary.BigEndian.PutUint16(frag[42:44], 1<<3) // fragOff = 1 (non-initial)
	copy(frag[48:], fragPayload)

	fpkt, ok := netutil.DecodeRawIP(frag, uint32(len(frag)), "tun0", time.Now())
	if !ok {
		t.Fatal("DecodeRawIP IPv6 non-initial fragment returned false")
	}
	if fpkt.Proto != proto.Proto(60) || fpkt.Src.Port() != 0 || fpkt.Dst.Port() != 0 || !bytes.Equal(fpkt.Payload, fragPayload) {
		t.Fatalf("unexpected IPv6 non-initial fragment: proto=%v src=%v dst=%v payload=%x", fpkt.Proto, fpkt.Src, fpkt.Dst, fpkt.Payload)
	}

	// IPv6 payloadLen == 0 with trailing link-layer padding must clamp payload to empty.
	padded := make([]byte, 40+16)
	padded[0] = 0x60
	padded[6] = byte(proto.UDP)
	copy(padded[8:24], src[:])
	copy(padded[24:40], dst[:])
	copy(padded[40:], bytes.Repeat([]byte{0xaa}, 16))
	ppkt, ok := netutil.DecodeRawIP(padded, uint32(len(padded)), "eth0", time.Now())
	if !ok || len(ppkt.Payload) != 0 || ppkt.Src.Port() != 0 || ppkt.Dst.Port() != 0 {
		t.Fatalf("expected empty payload and zero ports for payloadLen=0 padded IPv6, got ok=%v pkt=%+v", ok, ppkt)
	}

	// IPv6 AH (51) extension header followed by UDP must decode UDP ports and payload.
	ahLen := 16 // (hdrExtLen=2 + 2) * 4 = 16 bytes
	udpPayload := []byte("ah-udp")
	udpLen := 8 + len(udpPayload)
	ahPkt := make([]byte, 40+ahLen+udpLen)
	ahPkt[0] = 0x60
	binary.BigEndian.PutUint16(ahPkt[4:6], uint16(ahLen+udpLen))
	ahPkt[6] = 51 // AH
	copy(ahPkt[8:24], src[:])
	copy(ahPkt[24:40], dst[:])
	ahPkt[40] = byte(proto.UDP)
	ahPkt[41] = 2 // (2 + 2) * 4 = 16
	udpOff := 40 + ahLen
	binary.BigEndian.PutUint16(ahPkt[udpOff:udpOff+2], 4444)
	binary.BigEndian.PutUint16(ahPkt[udpOff+2:udpOff+4], 5555)
	binary.BigEndian.PutUint16(ahPkt[udpOff+4:udpOff+6], uint16(udpLen))
	copy(ahPkt[udpOff+8:], udpPayload)

	apkt, ok := netutil.DecodeRawIP(ahPkt, uint32(len(ahPkt)), "tun0", time.Now())
	if !ok || apkt.Proto != proto.UDP || apkt.Src.Port() != 4444 || apkt.Dst.Port() != 5555 || string(apkt.Payload) != "ah-udp" {
		t.Fatalf("unexpected IPv6+AH packet: ok=%v pkt=%+v", ok, apkt)
	}
}

func TestDecodeRawIPInvalid(t *testing.T) {
	cases := [][]byte{
		nil,
		{},
		{0x45, 0x00},                // truncated IPv4
		{0x43, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // ihl < 20
		{0x45, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // 0 < totLen < ihl
		{0x60, 0, 0, 0},                                                  // truncated IPv6
		{0x30, 0, 0, 0},             // unknown IP version
	}
	for i, raw := range cases {
		if pkt, ok := netutil.DecodeRawIP(raw, uint32(len(raw)), "any", time.Now()); ok || pkt != nil {
			t.Errorf("case %d: expected (nil, false), got (%+v, %v)", i, pkt, ok)
		}
	}
}

func TestExtractRawIP(t *testing.T) {
	raw4 := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 1000, 2000, []byte("ok"))
	raw6 := make([]byte, 40)
	raw6[0] = 0x60

	if _, err := netutil.ExtractRawIP(nil); err == nil {
		t.Fatal("expected error for nil packet")
	}

	// Prefers Capture.Raw over Payload.
	pkt := &packet.Packet{
		Payload: []byte("not-ip"),
		Capture: &packet.CaptureMeta{Raw: raw4},
	}
	got, err := netutil.ExtractRawIP(pkt)
	if err != nil || !bytes.Equal(got, raw4) {
		t.Fatalf("ExtractRawIP(Capture.Raw) = (%v, %v), want raw4", got, err)
	}

	// Ignores Capture.Raw when LinkType is non-Raw (e.g. Ethernet), even if leading bytes look like IPv4.
	ethPkt := &packet.Packet{
		Payload: []byte("not-ip"),
		Capture: &packet.CaptureMeta{Raw: raw4, HasLinkType: true, LinkType: 1},
	}
	if _, err := netutil.ExtractRawIP(ethPkt); err == nil {
		t.Fatal("expected ExtractRawIP to ignore non-Raw Capture.Raw")
	}

	// PrepareReplyDst rejects port 0.
	if _, err := netutil.PrepareReplyDst("udp server", "srv", context.Background(), &packet.Packet{
		Dst: netip.MustParseAddrPort("10.0.0.1:0"),
	}); err == nil {
		t.Fatal("expected PrepareReplyDst to reject port 0")
	}

	// Falls back to Payload for valid IPv4.
	got, err = netutil.ExtractRawIP(&packet.Packet{Payload: raw4})
	if err != nil || !bytes.Equal(got, raw4) {
		t.Fatalf("ExtractRawIP(Payload v4) = (%v, %v), want raw4", got, err)
	}

	// Falls back to Payload for valid IPv6.
	got, err = netutil.ExtractRawIP(&packet.Packet{Payload: raw6})
	if err != nil || !bytes.Equal(got, raw6) {
		t.Fatalf("ExtractRawIP(Payload v6) = (%v, %v), want raw6", got, err)
	}

	// Rejects non-IP payloads, including ASCII payloads whose first nibble is 4 or 6.
	for _, bad := range [][]byte{
		[]byte("plain text"),
		[]byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		[]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
		[]byte("hello world this is a long ascii string over forty bytes!!"),
		{0x43, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // IPv4 IHL < 20
		{0x45, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // IPv4 totLen < IHL
		{0x45, 0, 0, 99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // IPv4 totLen > len
	} {
		if _, err := netutil.ExtractRawIP(&packet.Packet{Payload: bad}); err == nil {
			t.Fatalf("expected error for non-IP/malformed payload %q", bad)
		}
	}

	// Synthesizes Raw IPv4+UDP when Capture.Raw is absent on a decoded UDP
	// packet, even if Payload starts with 'E' (0x45) and is >= 20 bytes.
	udpPkt := &packet.Packet{
		Src:     netip.MustParseAddrPort("10.0.0.1:4000"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:5000"),
		Proto:   proto.UDP,
		Payload: []byte("Error: payload starting with 0x45!"),
	}
	synth, err := netutil.ExtractRawIP(udpPkt)
	if err != nil {
		t.Fatalf("ExtractRawIP(UDP synth): %v", err)
	}
	decoded, ok := netutil.DecodeRawIP(synth, uint32(len(synth)), "tun0", time.Now())
	if !ok {
		t.Fatal("DecodeRawIP failed on synthesized UDP packet")
	}
	if decoded.Src != udpPkt.Src || decoded.Dst != udpPkt.Dst || decoded.Proto != proto.UDP ||
		string(decoded.Payload) != string(udpPkt.Payload) {
		t.Fatalf("decoded synthesized packet mismatch: got %+v, want %+v", decoded, udpPkt)
	}
}

func TestNormalizeAddrPort(t *testing.T) {
	mapped := netip.MustParseAddrPort("[::ffff:127.0.0.1]:9000")
	got := netutil.NormalizeAddrPort(mapped)
	if got.String() != "127.0.0.1:9000" {
		t.Fatalf("NormalizeAddrPort(%s) = %s; want 127.0.0.1:9000", mapped, got)
	}

	v6 := netip.MustParseAddrPort("[::1]:8080")
	if got := netutil.NormalizeAddrPort(v6); got != v6 {
		t.Fatalf("NormalizeAddrPort(%s) = %s; want %s", v6, got, v6)
	}
}

func TestIPv4ChecksumOddTrailingByte(t *testing.T) {
	// Odd-length buffer must include the trailing byte as high byte of a 16-bit word (RFC 1071).
	odd := []byte{0x00, 0x01, 0x02}
	even := []byte{0x00, 0x01, 0x02, 0x00}
	if got, want := netutil.IPv4Checksum(odd), netutil.IPv4Checksum(even); got != want {
		t.Fatalf("IPv4Checksum(%x) = %#04x; want %#04x", odd, got, want)
	}
}

func TestValidateHostPort(t *testing.T) {
	cases := []struct {
		addr           string
		allowEmptyHost bool
		allowZeroPort  bool
		wantErr        bool
	}{
		{"127.0.0.1:0", true, true, false},
		{":0", true, true, false},
		{"[::1]:9000", true, true, false},
		{"localhost:domain", false, false, false},
		{"127.0.0.1:9000", false, false, false},
		{":9000", false, false, true},
		{"127.0.0.1:0", false, false, true},
		{"127.0.0.1:65536", true, true, true},
		{"127.0.0.1:-1", true, true, true},
		{"127.0.0.1:999999999999999999999", true, true, true},
		{"127.0.0.1:", true, true, true},
		{"127.0.0.1:+80", true, true, true},
		{"127.0.0.1:foo bar", true, true, true},
		{"127.0.0.1:a--b", true, true, true},
		{"not-an-addr", true, true, true},
	}
	for _, tc := range cases {
		err := netutil.ValidateHostPort(tc.addr, tc.allowEmptyHost, tc.allowZeroPort)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateHostPort(%q, %v, %v) err = %v; wantErr=%v",
				tc.addr, tc.allowEmptyHost, tc.allowZeroPort, err, tc.wantErr)
		}
	}
}

func TestExtractRawIPRejectsL4PayloadInjectionAndMalformedUDPLen(t *testing.T) {
	innerRaw := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 1234, 5678, []byte("spoof"))

	// Decoded L4 TCP packet carrying raw IPv4 bytes in Payload must NOT be
	// injected as a raw L3 IP packet.
	tcpPkt := &packet.Packet{
		Proto:   proto.TCP,
		Src:     netip.MustParseAddrPort("192.0.2.1:1000"),
		Dst:     netip.MustParseAddrPort("192.0.2.2:80"),
		Payload: innerRaw,
	}
	if _, err := netutil.ExtractRawIP(tcpPkt); err == nil {
		t.Fatal("expected ExtractRawIP to reject raw IP bytes inside decoded TCP payload")
	}

	// Undecoded packet (no L3/L4 context) carrying raw IPv4 bytes in Payload is allowed.
	rawOnly := &packet.Packet{Payload: innerRaw}
	got, err := netutil.ExtractRawIP(rawOnly)
	if err != nil || !bytes.Equal(got, innerRaw) {
		t.Fatalf("ExtractRawIP(rawOnly) = (%x, %v); want innerRaw", got, err)
	}

	// Malformed UDP length (1..7) must not expose trailing L4 bytes as payload.
	badUDP := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 1234, 5678, []byte("secret"))
	binary.BigEndian.PutUint16(badUDP[24:26], 4) // udpLen=4 (< 8)
	pkt, ok := netutil.DecodeRawIP(badUDP, uint32(len(badUDP)), "eth0", time.Now())
	if !ok || len(pkt.Payload) != 0 {
		t.Fatalf("DecodeRawIP(malformed udpLen=4) ok=%v payload=%q; want ok=true empty payload", ok, pkt.Payload)
	}
}

func TestValidateOptionalRangeAndIsReadTimeout(t *testing.T) {
	if err := netutil.ValidateOptionalRange("udp", "workers", 0, 1, 1024); err != nil {
		t.Fatalf("zero value should be allowed: %v", err)
	}
	if err := netutil.ValidateOptionalRange("udp", "workers", 4, 1, 1024); err != nil {
		t.Fatalf("in-range value should be allowed: %v", err)
	}
	if err := netutil.ValidateOptionalRange("udp", "workers", -1, 1, 1024); err == nil {
		t.Fatal("negative value should fail")
	}
	if err := netutil.ValidateOptionalRange("udp", "workers", 1025, 1, 1024); err == nil {
		t.Fatal("above-max value should fail")
	}
	if err := netutil.ValidateOptionalRange("", "count", -1, 1, 0); err == nil {
		t.Fatal("negative value with unbounded max should fail")
	}

	if !netutil.IsReadTimeout(os.ErrDeadlineExceeded) {
		t.Fatal("IsReadTimeout(os.ErrDeadlineExceeded) = false; want true")
	}
	if netutil.IsReadTimeout(io.EOF) {
		t.Fatal("IsReadTimeout(io.EOF) = true; want false")
	}
}

func TestWakeOnCancelWaitsForInFlightWakeAndIsIdempotent(t *testing.T) {
	// Case 1: cleanup before cancel prevents wake and is safe to call twice.
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	var resets, wakes atomic.Int32
	stop1 := netutil.WakeOnCancel(ctx1, func() { resets.Add(1) }, func() { wakes.Add(1) })
	if resets.Load() != 1 {
		t.Fatalf("resets = %d; want 1", resets.Load())
	}
	stop1()
	stop1() // idempotent
	cancel1()
	time.Sleep(10 * time.Millisecond)
	if wakes.Load() != 0 {
		t.Fatalf("wake ran %d times after stop", wakes.Load())
	}

	// Case 2: cleanup blocks until an in-flight wake callback finishes.
	ctx2, cancel2 := context.WithCancel(context.Background())
	wakeStarted := make(chan struct{})
	releaseWake := make(chan struct{})
	var wakeFinished atomic.Bool

	stop2 := netutil.WakeOnCancel(ctx2, nil, func() {
		close(wakeStarted)
		<-releaseWake
		wakeFinished.Store(true)
	})
	cancel2()
	<-wakeStarted

	stopDone := make(chan struct{})
	go func() {
		stop2()
		close(stopDone)
	}()

	select {
	case <-stopDone:
		t.Fatal("stop returned while wake callback was still running")
	case <-time.After(15 * time.Millisecond):
	}

	close(releaseWake)
	select {
	case <-stopDone:
	case <-time.After(time.Second):
		t.Fatal("stop did not return after wake completed")
	}
	if !wakeFinished.Load() {
		t.Fatal("wakeFinished should be true once stop returns")
	}
	stop2() // idempotent after cancel too
}

type fakeReplyParent struct {
	name    string
	written int
	closed  int
}

func (f *fakeReplyParent) Name() string { return f.name }
func (f *fakeReplyParent) Close() error { f.closed++; return nil }
func (f *fakeReplyParent) WriteReply(_ context.Context, _ *packet.Packet) error {
	f.written++
	return nil
}

func TestReplyOutputAndValidateIfaceName(t *testing.T) {
	parent := &fakeReplyParent{name: "srv"}
	r1 := netutil.ReplyOutput[*fakeReplyParent]{Parent: parent}
	r2 := netutil.ReplyOutput[*fakeReplyParent]{Parent: parent}
	if r1 != r2 {
		t.Fatal("expected ReplyOutput values for same parent to compare equal")
	}
	if r1.Name() != "srv-reply" {
		t.Fatalf("Name() = %q; want srv-reply", r1.Name())
	}
	if err := r1.Write(context.Background(), &packet.Packet{}); err != nil || parent.written != 1 {
		t.Fatalf("Write: err=%v written=%d", err, parent.written)
	}
	if err := r1.Close(); err != nil || parent.closed != 1 {
		t.Fatalf("Close: err=%v closed=%d", err, parent.closed)
	}

	for _, okName := range []string{"eth0", "wg0", "any", "br-123456789012"} {
		if err := netutil.ValidateIfaceName(okName); err != nil {
			t.Errorf("ValidateIfaceName(%q) unexpected error: %v", okName, err)
		}
	}
	for _, badName := range []string{"", ".", "..", "too-long-iface-name", "eth/0", `eth\0`, "eth 0", "eth\x00"} {
		if err := netutil.ValidateIfaceName(badName); err == nil {
			t.Errorf("ValidateIfaceName(%q) expected error", badName)
		}
	}
}

func TestDecodeRawIPRichHeaders(t *testing.T) {
	ts := time.Unix(1700000000, 0)

	t.Run("IPv4TCPWithOptionsAndFlags", func(t *testing.T) {
		// IPv4 (24 bytes with 4 bytes options) + TCP (28 bytes with NOP+NOP+MSS=1460+END) + payload
		payload := []byte("syn-data")
		raw := make([]byte, 24+28+len(payload))
		raw[0] = 0x46                         // IPv4, IHL=6 (24 bytes)
		raw[1] = (46 << 2) | 0x02             // DSCP=46 (EF), ECN=2 (ECT(0))
		binary.BigEndian.PutUint16(raw[2:4], uint16(len(raw)))
		binary.BigEndian.PutUint16(raw[4:6], 0x1234) // IP ID
		binary.BigEndian.PutUint16(raw[6:8], 0xc000) // Evil + DF, offset 0
		raw[8] = 57                                  // TTL
		raw[9] = byte(proto.TCP)
		copy(raw[12:16], []byte{10, 0, 0, 1})
		copy(raw[16:20], []byte{10, 0, 0, 2})

		tcp := raw[24:]
		binary.BigEndian.PutUint16(tcp[0:2], 54321)
		binary.BigEndian.PutUint16(tcp[2:4], 443)
		binary.BigEndian.PutUint32(tcp[4:8], 0x11223344) // Seq
		binary.BigEndian.PutUint32(tcp[8:12], 0x55667788) // Ack
		tcp[12] = 7 << 4                                  // DataOffset=28 bytes
		tcp[13] = byte(packet.TCPFlagSYN | packet.TCPFlagACK | packet.TCPFlagECE)
		binary.BigEndian.PutUint16(tcp[14:16], 64240) // Window
		binary.BigEndian.PutUint16(tcp[16:18], 0xabcd) // Checksum
		binary.BigEndian.PutUint16(tcp[18:20], 9)      // Urgent
		// Options: NOP (1), NOP (1), MSS (2, 4, 1460), END (0), pad (0)
		tcp[20] = 1
		tcp[21] = 1
		tcp[22] = 2
		tcp[23] = 4
		binary.BigEndian.PutUint16(tcp[24:26], 1460)
		tcp[26] = 0
		copy(tcp[28:], payload)

		pkt, ok := netutil.DecodeRawIP(raw, uint32(len(raw)), "eth0", ts)
		if !ok {
			t.Fatal("DecodeRawIP returned false")
		}
		if pkt.IP == nil {
			t.Fatal("expected pkt.IP to be populated")
		}
		if pkt.IP.Version != 4 || pkt.IP.TTL != 57 || pkt.IP.DSCP != 46 || pkt.IP.ECN != 2 ||
			pkt.IP.ID != 0x1234 || pkt.IP.Flags != (packet.IPFlagDF|packet.IPFlagEvil) ||
			pkt.IP.FragOffset != 0 || pkt.IP.IsFragment() || pkt.IP.HeaderLen != 24 || pkt.IP.FlowLabel != 0 {
			t.Fatalf("unexpected IPHeader: %+v", pkt.IP)
		}
		if pkt.TCP == nil {
			t.Fatal("expected pkt.TCP to be populated")
		}
		if pkt.TCP.Seq != 0x11223344 || pkt.TCP.Ack != 0x55667788 || pkt.TCP.DataOffset != 28 ||
			pkt.TCP.Flags != (packet.TCPFlagSYN|packet.TCPFlagACK|packet.TCPFlagECE) ||
			pkt.TCP.Window != 64240 || pkt.TCP.Checksum != 0xabcd || pkt.TCP.Urgent != 9 || pkt.TCP.MSS != 1460 {
			t.Fatalf("unexpected TCPHeader: %+v", pkt.TCP)
		}
		if pkt.ICMP != nil {
			t.Fatalf("expected nil ICMP header on TCP packet, got %+v", pkt.ICMP)
		}
		if string(pkt.Payload) != "syn-data" {
			t.Fatalf("Payload = %q; want syn-data", pkt.Payload)
		}
	})

	t.Run("IPv4InitialFragment", func(t *testing.T) {
		raw := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 1000, 2000, []byte("part1"))
		binary.BigEndian.PutUint16(raw[6:8], 0x2000) // MF=1, offset=0
		pkt, ok := netutil.DecodeRawIP(raw, uint32(len(raw)), "eth0", ts)
		if !ok || pkt.IP == nil {
			t.Fatalf("DecodeRawIP failed: ok=%v ip=%v", ok, pkt.IP)
		}
		if pkt.IP.Flags&packet.IPFlagMF == 0 || pkt.IP.FragOffset != 0 || !pkt.IP.IsFragment() {
			t.Fatalf("expected initial fragment metadata, got %+v", pkt.IP)
		}
	})

	t.Run("IPv6TrafficClassFlowLabelAndFragment", func(t *testing.T) {
		src := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
		dst := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
		// IPv6 (40) + Fragment (8, MF=1, off=10, ID=0xdeadbeef) + 4 bytes data
		raw := make([]byte, 40+8+4)
		// Version=6, TC=(DSCP=10<<2 | ECN=3)=0x2b, FlowLabel=0xabcde
		vtf := uint32(6)<<28 | uint32(0x2b)<<20 | 0xabcde
		binary.BigEndian.PutUint32(raw[0:4], vtf)
		binary.BigEndian.PutUint16(raw[4:6], 12)
		raw[6] = 44 // Fragment header
		raw[7] = 128 // Hop Limit
		copy(raw[8:24], src[:])
		copy(raw[24:40], dst[:])
		raw[40] = byte(proto.TCP)
		binary.BigEndian.PutUint16(raw[42:44], (10<<3)|0x0001) // fragOff=10, MF=1
		binary.BigEndian.PutUint32(raw[44:48], 0xdeadbeef)

		pkt, ok := netutil.DecodeRawIP(raw, uint32(len(raw)), "tun0", ts)
		if !ok || pkt.IP == nil {
			t.Fatalf("DecodeRawIP IPv6 failed: ok=%v ip=%v", ok, pkt.IP)
		}
		if pkt.IP.Version != 6 || pkt.IP.TTL != 128 || pkt.IP.DSCP != 10 || pkt.IP.ECN != 3 ||
			pkt.IP.FlowLabel != 0xabcde || pkt.IP.HeaderLen != 48 ||
			pkt.IP.Flags != packet.IPFlagMF || pkt.IP.FragOffset != 10 ||
			pkt.IP.ID != 0xdeadbeef || !pkt.IP.IsFragment() {
			t.Fatalf("unexpected IPv6 IPHeader: %+v", pkt.IP)
		}
		if pkt.TCP != nil {
			t.Fatalf("expected nil TCP on non-initial fragment, got %+v", pkt.TCP)
		}
	})

	t.Run("ICMPv4AndICMPv6", func(t *testing.T) {
		// ICMPv4 Echo Request (type=8, code=0, id=0x1111, seq=0x0005)
		echo := make([]byte, 28)
		echo[0] = 0x45
		binary.BigEndian.PutUint16(echo[2:4], 28)
		echo[8] = 64
		echo[9] = byte(proto.ICMP)
		copy(echo[12:16], []byte{10, 0, 0, 1})
		copy(echo[16:20], []byte{10, 0, 0, 2})
		echo[20] = 8
		echo[21] = 0
		binary.BigEndian.PutUint16(echo[22:24], 0x2233)
		binary.BigEndian.PutUint16(echo[24:26], 0x1111)
		binary.BigEndian.PutUint16(echo[26:28], 5)

		pkt, ok := netutil.DecodeRawIP(echo, 28, "eth0", ts)
		if !ok || pkt.ICMP == nil {
			t.Fatalf("ICMPv4 decode failed: ok=%v icmp=%v", ok, pkt.ICMP)
		}
		if pkt.ICMP.Type != 8 || pkt.ICMP.Code != 0 || pkt.ICMP.Checksum != 0x2233 || pkt.ICMP.ID != 0x1111 || pkt.ICMP.Seq != 5 {
			t.Fatalf("unexpected ICMPv4 header: %+v", pkt.ICMP)
		}

		// ICMPv4 Dest Unreachable (type=3, code=1) should not populate Echo ID/Seq.
		unreach := bytes.Clone(echo)
		unreach[20] = 3
		unreach[21] = 1
		upkt, ok := netutil.DecodeRawIP(unreach, 28, "eth0", ts)
		if !ok || upkt.ICMP == nil || upkt.ICMP.Type != 3 || upkt.ICMP.Code != 1 || upkt.ICMP.ID != 0 || upkt.ICMP.Seq != 0 {
			t.Fatalf("unexpected ICMPv4 unreachable header: ok=%v icmp=%+v", ok, upkt.ICMP)
		}

		// ICMPv6 Echo Request (type=128, code=0, id=0x4444, seq=9)
		v6 := make([]byte, 48)
		v6[0] = 0x60
		binary.BigEndian.PutUint16(v6[4:6], 8)
		v6[6] = byte(proto.ICMPv6)
		v6[7] = 64
		v6[23] = 1
		v6[39] = 2
		v6[40] = 128
		v6[41] = 0
		binary.BigEndian.PutUint16(v6[42:44], 0x9988)
		binary.BigEndian.PutUint16(v6[44:46], 0x4444)
		binary.BigEndian.PutUint16(v6[46:48], 9)

		v6pkt, ok := netutil.DecodeRawIP(v6, 48, "eth0", ts)
		if !ok || v6pkt.ICMP == nil || v6pkt.ICMP.Type != 128 || v6pkt.ICMP.Code != 0 || v6pkt.ICMP.Checksum != 0x9988 || v6pkt.ICMP.ID != 0x4444 || v6pkt.ICMP.Seq != 9 {
			t.Fatalf("unexpected ICMPv6 header: ok=%v icmp=%+v", ok, v6pkt.ICMP)
		}
	})

	t.Run("PayloadSubSliceCappedAndNoMetaMapAlloc", func(t *testing.T) {
		raw := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 1000, 2000, []byte("hello"))
		// Add trailing padding after IP total length so Payload ends before len(raw).
		padded := append(bytes.Clone(raw), 0xaa, 0xbb, 0xcc, 0xdd)
		pkt, ok := netutil.DecodeRawIP(padded, uint32(len(padded)), "eth0", ts)
		if !ok {
			t.Fatal("DecodeRawIP returned false")
		}
		if pkt.Meta != nil {
			t.Fatalf("expected nil Meta map from DecodeRawIP, got %v", pkt.Meta)
		}
		if pkt.Capture == nil || !bytes.Equal(pkt.Capture.Raw, padded) {
			t.Fatalf("unexpected CaptureMeta: %+v", pkt.Capture)
		}
		if cap(pkt.Payload) != len(pkt.Payload) {
			t.Fatalf("expected capped payload capacity (%d), got %d", len(pkt.Payload), cap(pkt.Payload))
		}
		// Appending to pkt.Payload must allocate a new buffer and not clobber Capture.Raw trailing bytes.
		extended := append(pkt.Payload, '!')
		if string(extended) != "hello!" || pkt.Capture.Raw[len(raw)] != 0xaa {
			t.Fatalf("append clobbered Capture.Raw: extended=%q trailing=%x", extended, pkt.Capture.Raw[len(raw):])
		}
	})
}

func BenchmarkDecodeRawIP(b *testing.B) {
	ts := time.Unix(1700000000, 0)
	udp4 := buildIPv4UDP([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 51820, 51820, []byte("hello-world-payload"))
	tcp4 := buildIPv4TCP([4]byte{192, 168, 1, 10}, [4]byte{192, 168, 1, 20}, 54321, 443, []byte("GET / HTTP/1.1\r\n"))
	src6 := [16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	dst6 := [16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	udp6 := buildIPv6WithExtHeaders(src6, dst6, 1234, 5678, []byte("v6-data"))

	b.Run("IPv4UDP", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			pkt, ok := netutil.DecodeRawIP(udp4, uint32(len(udp4)), "eth0", ts)
			if !ok || pkt == nil {
				b.Fatal("decode failed")
			}
		}
	})
	b.Run("IPv4TCP", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			pkt, ok := netutil.DecodeRawIP(tcp4, uint32(len(tcp4)), "eth0", ts)
			if !ok || pkt == nil {
				b.Fatal("decode failed")
			}
		}
	})
	b.Run("IPv6UDP", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			pkt, ok := netutil.DecodeRawIP(udp6, uint32(len(udp6)), "tun0", ts)
			if !ok || pkt == nil {
				b.Fatal("decode failed")
			}
		}
	})
}
