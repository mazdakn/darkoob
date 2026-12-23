package packet

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/net/proto"
)

func TestPacketStringWithName(t *testing.T) {
	pkt := &Packet{
		Name:  "web-traffic",
		Proto: proto.TCP,
		Src:   netip.MustParseAddrPort("10.0.0.1:12345"),
		Dst:   netip.MustParseAddrPort("192.168.1.1:80"),
	}
	if got := pkt.String(); got != "web-traffic" {
		t.Errorf("pkt.String() = %q; want %q", got, "web-traffic")
	}

	pkt2 := &Packet{
		Proto: proto.TCP,
		Src:   netip.MustParseAddrPort("10.0.0.1:12345"),
		Dst:   netip.MustParseAddrPort("192.168.1.1:80"),
	}
	if got := pkt2.String(); got != "tcp{10.0.0.1:12345->192.168.1.1:80}" {
		t.Errorf("pkt2.String() = %q; want %q", got, "tcp{10.0.0.1:12345->192.168.1.1:80}")
	}
}

func TestPacketStringIPv4(t *testing.T) {
	tests := []struct {
		name     string
		packet   *Packet
		expected string
	}{
		{
			name: "TCPPacket",
			packet: &Packet{
				Proto: proto.TCP,
				Src:   netip.MustParseAddrPort("172.16.0.1:50000"),
				Dst:   netip.MustParseAddrPort("1.1.1.1:443"),
			},
			expected: "tcp{172.16.0.1:50000->1.1.1.1:443}",
		},
		{
			name: "UDPPacket",
			packet: &Packet{
				Proto: proto.UDP,
				Src:   netip.MustParseAddrPort("192.168.0.1:55555"),
				Dst:   netip.MustParseAddrPort("8.8.8.8:53"),
			},
			expected: "udp{192.168.0.1:55555->8.8.8.8:53}",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.packet.String(); got != tt.expected {
				t.Errorf("packet.String() = %q; want %q", got, tt.expected)
			}
		})
	}
}

func TestPacketStringIPv6(t *testing.T) {
	tests := []struct {
		name     string
		packet   *Packet
		expected string
	}{
		{
			name: "FullPacket",
			packet: &Packet{
				Proto: proto.TCP,
				Src:   netip.MustParseAddrPort("[2001:db8::1]:12345"),
				Dst:   netip.MustParseAddrPort("[cafe::1]:80"),
			},
			expected: "tcp{[2001:db8::1]:12345->[cafe::1]:80}",
		},
		{
			name: "LinkLocal",
			packet: &Packet{
				Proto: proto.TCP,
				Src:   netip.MustParseAddrPort("[dead:beef::1]:44444"),
				Dst:   netip.MustParseAddrPort("[fe80::1]:443"),
			},
			expected: "tcp{[dead:beef::1]:44444->[fe80::1]:443}",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.packet.String(); got != tt.expected {
				t.Errorf("packet.String() = %q; want %q", got, tt.expected)
			}
		})
	}
}

func TestPacketStringEmptyAndPartial(t *testing.T) {
	empty := &Packet{}
	if got := empty.String(); got != "0{invalid IP:0->invalid IP:0}" {
		t.Errorf("empty.String() = %q; want %q", got, "0{invalid IP:0->invalid IP:0}")
	}

	pkt1 := &Packet{Proto: proto.TCP}
	if got := pkt1.String(); got != "tcp{invalid IP:0->invalid IP:0}" {
		t.Errorf("pkt1.String() = %q; want %q", got, "tcp{invalid IP:0->invalid IP:0}")
	}

	pkt2 := &Packet{
		Src: netip.AddrPortFrom(netip.Addr{}, 1234),
		Dst: netip.AddrPortFrom(netip.Addr{}, 5678),
	}
	if got := pkt2.String(); got != "0{invalid IP:1234->invalid IP:5678}" {
		t.Errorf("pkt2.String() = %q; want %q", got, "0{invalid IP:1234->invalid IP:5678}")
	}

	pkt3 := &Packet{
		Src: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), 0),
		Dst: netip.AddrPortFrom(netip.MustParseAddr("192.168.1.1"), 0),
	}
	if got := pkt3.String(); got != "0{10.0.0.1:0->192.168.1.1:0}" {
		t.Errorf("pkt3.String() = %q; want %q", got, "0{10.0.0.1:0->192.168.1.1:0}")
	}
}

func TestPacketMetaAndClone(t *testing.T) {
	var nilPkt *Packet
	if nilPkt.Clone() != nil {
		t.Error("nil.Clone() expected nil")
	}
	if _, ok := nilPkt.GetMeta("k"); ok {
		t.Error("nil.GetMeta() expected false")
	}
	if got := nilPkt.String(); got != "<nil>" {
		t.Errorf("nil.String() = %q; want <nil>", got)
	}
	nilPkt.SetMeta("k", "v")

	orig := &Packet{
		Proto:   proto.UDP,
		Src:     netip.MustParseAddrPort("10.0.0.1:1234"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:5678"),
		Payload: []byte("hello"),
		Size:    5,
		Meta:    map[string]any{"tag": "v1"},
	}

	if v, ok := orig.GetMeta("tag"); !ok || v != "v1" {
		t.Fatalf("GetMeta(tag) = (%v, %v); want (v1, true)", v, ok)
	}
	if _, ok := orig.GetMeta("missing"); ok {
		t.Fatal("GetMeta(missing) expected false")
	}

	cp := orig.Clone()
	if !bytes.Equal(cp.Payload, orig.Payload) {
		t.Fatalf("Clone payload = %q; want %q", cp.Payload, orig.Payload)
	}
	cp.Payload[0] = 'X'
	cp.SetMeta("tag", "v2")
	cp.SetMeta("extra", 42)
	cp.SetMeta("", "ignored")
	if _, ok := cp.GetMeta(""); ok {
		t.Error("SetMeta with empty key should be ignored")
	}

	if string(orig.Payload) != "hello" {
		t.Errorf("mutating clone payload affected original: got %q", orig.Payload)
	}
	if v, _ := orig.GetMeta("tag"); v != "v1" {
		t.Errorf("mutating clone meta affected original: got %v", v)
	}
	if _, ok := orig.GetMeta("extra"); ok {
		t.Error("adding meta to clone affected original")
	}
}

func TestPacketCloneDeepCopiesNestedMeta(t *testing.T) {
	orig := &Packet{
		Meta: map[string]any{
			"bytes":  []byte("abc"),
			"tags":   []string{"a", "b"},
			"list":   []any{"x", map[string]any{"k": "v"}},
			"nested": map[string]any{"inner": "orig"},
		},
	}

	cp := orig.Clone()
	cp.Meta["bytes"].([]byte)[0] = 'Z'
	cp.Meta["tags"].([]string)[0] = "Z"
	cp.Meta["list"].([]any)[1].(map[string]any)["k"] = "mutated"
	cp.Meta["nested"].(map[string]any)["inner"] = "mutated"

	if got := string(orig.Meta["bytes"].([]byte)); got != "abc" {
		t.Errorf("orig bytes mutated: %q", got)
	}
	if got := orig.Meta["tags"].([]string)[0]; got != "a" {
		t.Errorf("orig tags mutated: %q", got)
	}
	if got := orig.Meta["list"].([]any)[1].(map[string]any)["k"]; got != "v" {
		t.Errorf("orig nested list map mutated: %v", got)
	}
	if got := orig.Meta["nested"].(map[string]any)["inner"]; got != "orig" {
		t.Errorf("orig nested map mutated: %v", got)
	}
}

func TestPacketSetPayload(t *testing.T) {
	p1 := &Packet{Payload: []byte("hi")}
	p1.SetPayload([]byte("hello"))
	if string(p1.Payload) != "hello" || p1.Size != 5 {
		t.Fatalf("p1 = (%q, %d); want (hello, 5)", p1.Payload, p1.Size)
	}

	p2 := &Packet{Payload: []byte("hello"), Size: 25}
	p2.SetPayload([]byte("hello world"))
	if p2.Size != 31 {
		t.Fatalf("p2 grown Size = %d; want 31", p2.Size)
	}
	p2.SetPayload([]byte("hi"))
	if p2.Size != 22 {
		t.Fatalf("p2 shrunk Size = %d; want 22", p2.Size)
	}

	p3 := &Packet{Payload: []byte("1234567890"), Size: 5}
	p3.SetPayload([]byte("abcd"))
	if p3.Size != 4 {
		t.Fatalf("p3 clamped Size = %d; want 4", p3.Size)
	}

	src := []byte("safe")
	p1.SetPayload(src)
	src[0] = 'X'
	if string(p1.Payload) != "safe" {
		t.Fatalf("p1.Payload aliased caller buffer: %q", p1.Payload)
	}

	var nilPkt *Packet
	nilPkt.SetPayload([]byte("ignored"))
	nilPkt.InvalidateCaptureRaw()

	captured := &Packet{
		Payload: []byte("orig"),
		Meta: map[string]any{
			MetaCaptureRaw:     []byte{0x45, 0, 0, 20},
			MetaCaptureOrigLen: uint32(28),
			"custom":           "keep",
		},
	}
	captured.SetPayload([]byte("updated"))
	if _, ok := captured.GetMeta(MetaCaptureRaw); ok {
		t.Fatal("expected SetPayload to invalidate MetaCaptureRaw")
	}
	if _, ok := captured.GetMeta(MetaCaptureOrigLen); ok {
		t.Fatal("expected SetPayload to invalidate MetaCaptureOrigLen")
	}
	if v, ok := captured.GetMeta("custom"); !ok || v != "keep" {
		t.Fatalf("expected custom meta preserved, got (%v, %v)", v, ok)
	}
}

func TestHeadersFlagsParseAndClone(t *testing.T) {
	// IPFlags parsing & formatting.
	ipf, err := ParseIPFlags("df, mf")
	if err != nil || ipf != IPFlagDF|IPFlagMF || !ipf.Has(IPFlagDF) || !ipf.HasAny(IPFlagEvil|IPFlagMF) || ipf.String() != "DF,MF" {
		t.Fatalf("ParseIPFlags(df, mf) = (%v, %v, %q)", ipf, err, ipf.String())
	}
	if evil, err := ParseIPFlags("EVIL"); err != nil || evil != IPFlagEvil || evil.String() != "EVIL" {
		t.Fatalf("ParseIPFlags(EVIL) = (%v, %v, %q)", evil, err, evil.String())
	}
	if none, err := ParseIPFlags("none"); err != nil || none != 0 || none.String() != "" {
		t.Fatalf("ParseIPFlags(none) = (%v, %v, %q)", none, err, none.String())
	}
	for _, bad := range []string{"", "bogus", "df,none", "df,"} {
		if _, err := ParseIPFlags(bad); err == nil {
			t.Errorf("ParseIPFlags(%q) expected error", bad)
		}
	}

	// IPHeader.IsFragment.
	var nilIP *IPHeader
	if nilIP.IsFragment() {
		t.Fatal("nil IPHeader should not be a fragment")
	}
	if (&IPHeader{Flags: IPFlagDF}).IsFragment() {
		t.Fatal("unfragmented IPHeader should not report IsFragment")
	}
	if !(&IPHeader{Flags: IPFlagMF}).IsFragment() {
		t.Fatal("MF IPHeader should report IsFragment")
	}
	if !(&IPHeader{FragOffset: 185}).IsFragment() {
		t.Fatal("non-zero FragOffset IPHeader should report IsFragment")
	}

	// TCPFlags parsing & formatting.
	tf, err := ParseTCPFlags("syn, ack, psh")
	if err != nil || tf != TCPFlagSYN|TCPFlagACK|TCPFlagPSH || !tf.Has(TCPFlagSYN|TCPFlagACK) || !tf.HasAny(TCPFlagFIN|TCPFlagPSH) || tf.String() != "SYN,ACK,PSH" {
		t.Fatalf("ParseTCPFlags(syn, ack, psh) = (%v, %v, %q)", tf, err, tf.String())
	}
	all, err := ParseTCPFlags("fin,syn,rst,psh,ack,urg,ece,cwr")
	if err != nil || all != 0xff || all.String() != "SYN,ACK,FIN,RST,PSH,URG,ECE,CWR" {
		t.Fatalf("ParseTCPFlags(all) = (%#x, %v, %q)", uint8(all), err, all.String())
	}
	if none, err := ParseTCPFlags("NONE"); err != nil || none != 0 || none.String() != "" {
		t.Fatalf("ParseTCPFlags(NONE) = (%v, %v, %q)", none, err, none.String())
	}
	for _, bad := range []string{"", "foo", "syn,none", "syn,"} {
		if _, err := ParseTCPFlags(bad); err == nil {
			t.Errorf("ParseTCPFlags(%q) expected error", bad)
		}
	}

	// Clone deep-copies IP, TCP, and ICMP header structs.
	orig := &Packet{
		Proto: proto.TCP,
		IP:    &IPHeader{Version: 4, TTL: 64, Flags: IPFlagDF, ID: 42},
		TCP:   &TCPHeader{Seq: 100, Ack: 200, Flags: TCPFlagSYN, MSS: 1460},
		ICMP:  &ICMPHeader{Type: 8, Code: 0, ID: 7, Seq: 3},
	}
	cp := orig.Clone()
	cp.IP.TTL = 1
	cp.TCP.Flags = TCPFlagRST
	cp.ICMP.Type = 0
	if orig.IP.TTL != 64 || orig.TCP.Flags != TCPFlagSYN || orig.ICMP.Type != 8 {
		t.Fatalf("mutating cloned headers affected original: IP=%+v TCP=%+v ICMP=%+v", orig.IP, orig.TCP, orig.ICMP)
	}
}

func TestCaptureMetaGetDelInvalidateAndClone(t *testing.T) {
	ts := time.Unix(1700000000, 500)
	pkt := &Packet{
		Proto:   proto.UDP,
		Payload: []byte("abc"),
		Capture: &CaptureMeta{
			Raw:         []byte{0x45, 0x00, 0x00, 0x20},
			Timestamp:   ts,
			LinkType:    101,
			HasLinkType: true,
			OrigLen:     64,
		},
	}

	if v, ok := pkt.GetMeta(MetaCaptureRaw); !ok || !bytes.Equal(v.([]byte), pkt.Capture.Raw) {
		t.Fatalf("GetMeta(MetaCaptureRaw) = (%v, %v)", v, ok)
	}
	if v, ok := pkt.GetMeta(MetaCaptureTimestamp); !ok || !v.(time.Time).Equal(ts) {
		t.Fatalf("GetMeta(MetaCaptureTimestamp) = (%v, %v)", v, ok)
	}
	if v, ok := pkt.GetMeta(MetaCaptureLinkType); !ok || v.(uint32) != 101 {
		t.Fatalf("GetMeta(MetaCaptureLinkType) = (%v, %v)", v, ok)
	}
	if v, ok := pkt.GetMeta(MetaCaptureOrigLen); !ok || v.(uint32) != 64 {
		t.Fatalf("GetMeta(MetaCaptureOrigLen) = (%v, %v)", v, ok)
	}

	// Clone deep-copies Capture.Raw.
	cp := pkt.Clone()
	cp.Capture.Raw[0] = 0x60
	if pkt.Capture.Raw[0] != 0x45 {
		t.Fatalf("mutating cloned Capture.Raw affected original: %x", pkt.Capture.Raw)
	}

	// Meta map overrides CaptureMeta when explicitly set.
	overrideTS := time.Unix(1800000000, 0)
	pkt.SetMeta(MetaCaptureTimestamp, overrideTS)
	if v, ok := pkt.GetMeta(MetaCaptureTimestamp); !ok || !v.(time.Time).Equal(overrideTS) {
		t.Fatalf("expected Meta override for timestamp, got (%v, %v)", v, ok)
	}

	// InvalidateCaptureRaw clears Raw & OrigLen while preserving Timestamp & LinkType.
	pkt.InvalidateCaptureRaw()
	if _, ok := pkt.GetMeta(MetaCaptureRaw); ok {
		t.Fatal("expected MetaCaptureRaw cleared after InvalidateCaptureRaw")
	}
	if _, ok := pkt.GetMeta(MetaCaptureOrigLen); ok {
		t.Fatal("expected MetaCaptureOrigLen cleared after InvalidateCaptureRaw")
	}
	if _, ok := pkt.GetMeta(MetaCaptureLinkType); !ok {
		t.Fatal("expected MetaCaptureLinkType preserved after InvalidateCaptureRaw")
	}

	// DelMeta clears CaptureMeta fields too.
	pkt.DelMeta(MetaCaptureLinkType)
	pkt.DelMeta(MetaCaptureTimestamp)
	if _, ok := pkt.GetMeta(MetaCaptureLinkType); ok {
		t.Fatal("expected MetaCaptureLinkType cleared after DelMeta")
	}
	if _, ok := pkt.GetMeta(MetaCaptureTimestamp); ok {
		t.Fatal("expected MetaCaptureTimestamp cleared after DelMeta")
	}
}

func BenchmarkPacketCloneL3(b *testing.B) {
	pkt := &Packet{
		Proto:   proto.TCP,
		Src:     netip.MustParseAddrPort("10.0.0.1:44321"),
		Dst:     netip.MustParseAddrPort("10.0.0.2:443"),
		Payload: []byte("hello world"),
		IP:      &IPHeader{Version: 4, TTL: 64, Flags: IPFlagDF, HeaderLen: 20},
		TCP:     &TCPHeader{Seq: 1, Ack: 2, Flags: TCPFlagACK, DataOffset: 20},
		Capture: &CaptureMeta{
			Raw:         make([]byte, 64),
			Timestamp:   time.Unix(1700000000, 0),
			LinkType:    101,
			HasLinkType: true,
			OrigLen:     64,
		},
	}

	b.ReportAllocs()
	for b.Loop() {
		_ = pkt.Clone()
	}
}
