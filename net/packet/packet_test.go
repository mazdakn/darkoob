package packet

import (
	"bytes"
	"net/netip"
	"testing"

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
