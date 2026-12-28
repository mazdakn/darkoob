package filter

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/mazdakn/darkoob/net/proto"
)

func TestByteSet(t *testing.T) {
	ps := newByteSet([]proto.Proto{proto.TCP, proto.UDP, proto.Proto(255)})
	for _, want := range []proto.Proto{proto.TCP, proto.UDP, proto.Proto(255)} {
		if !ps.match(want) {
			t.Errorf("byteSet should match %v", want)
		}
	}
	for _, reject := range []proto.Proto{proto.ICMP, proto.ICMPv6, proto.Proto(0)} {
		if ps.match(reject) {
			t.Errorf("byteSet should not match %v", reject)
		}
	}
}

func TestIPSetNormalizationAndPrefixEdgeCases(t *testing.T) {
	s, err := newIPSet([]string{
		"10.0.0.1",
		"::ffff:192.0.2.0/120", // IPv4-mapped /120 -> 192.0.2.0/24
		"::ffff:198.51.100.1",  // IPv4-mapped single IP -> 198.51.100.1
		"fe80::1%eth0",         // zoned IPv6 -> fe80::1
		"::ffff:10.0.0.0/64",   // IPv4-mapped with prefix < 96 stays valid IPv6 ::/64
	})
	if err != nil {
		t.Fatalf("newIPSet: %v", err)
	}

	for _, raw := range []string{
		"10.0.0.1",
		"::ffff:10.0.0.1",
		"192.0.2.42",
		"::ffff:192.0.2.42",
		"198.51.100.1",
		"fe80::1",
		"fe80::1%wlan0",
		"::1", // inside ::/64
	} {
		if !s.match(netip.MustParseAddr(raw)) {
			t.Errorf("expected ipSet to match %q", raw)
		}
	}
	for _, raw := range []string{"10.0.0.2", "192.0.3.1", "2001:db8::1"} {
		if s.match(netip.MustParseAddr(raw)) {
			t.Errorf("expected ipSet not to match %q", raw)
		}
	}

	// Verify ::ffff:10.0.0.0/16 does not silently become IPv4 10.0.0.0/16.
	v6Only, err := newIPSet([]string{"::ffff:10.0.0.0/16"})
	if err != nil {
		t.Fatalf("newIPSet(::ffff:10.0.0.0/16): %v", err)
	}
	if v6Only.match(netip.MustParseAddr("10.0.1.2")) {
		t.Fatal("::ffff:10.0.0.0/16 must not match IPv4 10.0.1.2")
	}
	if !v6Only.match(netip.MustParseAddr("::1")) {
		t.Fatal("::ffff:10.0.0.0/16 should match IPv6 ::1")
	}

	if _, err := newIPSet([]string{"not-an-ip"}); err == nil {
		t.Fatal("expected error for invalid IP/CIDR")
	}

	// Default routes (/0), overlapping prefixes in both orders, and invalid IP.
	for _, entries := range [][]string{
		{"10.0.0.0/8", "10.1.2.0/24"},
		{"10.1.2.0/24", "10.0.0.0/8"},
	} {
		ov, err := newIPSet(entries)
		if err != nil {
			t.Fatalf("newIPSet(%v): %v", entries, err)
		}
		if !ov.match(netip.MustParseAddr("10.1.2.3")) || !ov.match(netip.MustParseAddr("10.250.0.1")) || ov.match(netip.MustParseAddr("11.0.0.1")) {
			t.Fatalf("unexpected overlapping match for %v", entries)
		}
		if ov.match(netip.Addr{}) {
			t.Fatal("expected invalid Addr not to match")
		}
	}

	anyV4, err := newIPSet([]string{"0.0.0.0/0"})
	if err != nil {
		t.Fatalf("newIPSet(0.0.0.0/0): %v", err)
	}
	if !anyV4.match(netip.MustParseAddr("203.0.113.9")) || anyV4.match(netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("0.0.0.0/0 must match all IPv4 and no IPv6")
	}

	anyV6, err := newIPSet([]string{"::/0"})
	if err != nil {
		t.Fatalf("newIPSet(::/0): %v", err)
	}
	if !anyV6.match(netip.MustParseAddr("2001:db8::1")) || anyV6.match(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("::/0 must match all IPv6 and no IPv4")
	}
}

func BenchmarkIPSetLargeCIDRList(b *testing.B) {
	entries := make([]string, 0, 1024)
	for i := range 1024 {
		entries = append(entries, fmt.Sprintf("10.%d.%d.0/24", (i>>8)&0xff, i&0xff))
	}
	s, err := newIPSet(entries)
	if err != nil {
		b.Fatalf("newIPSet: %v", err)
	}
	hit := netip.MustParseAddr("10.3.255.42")
	miss := netip.MustParseAddr("192.168.1.1")

	b.ReportAllocs()
	for b.Loop() {
		if !s.match(hit) || s.match(miss) {
			b.Fatal("unexpected match result")
		}
	}
}

func TestIPPortSet(t *testing.T) {
	s, err := newIPPortSet([]string{
		"10.0.0.1:80",
		"[::ffff:10.0.0.2]:443",
		"[2001:db8::1]:53",
	})
	if err != nil {
		t.Fatalf("newIPPortSet: %v", err)
	}

	for _, raw := range []string{
		"10.0.0.1:80",
		"[::ffff:10.0.0.1]:80",
		"10.0.0.2:443",
		"[2001:db8::1]:53",
	} {
		if !s.match(netip.MustParseAddrPort(raw)) {
			t.Errorf("expected ipPortSet to match %q", raw)
		}
	}
	if s.match(netip.AddrPort{}) {
		t.Error("expected ipPortSet not to match invalid AddrPort")
	}
	for _, raw := range []string{
		"10.0.0.1:81",
		"10.0.0.2:80",
		"[2001:db8::1]:54",
	} {
		if s.match(netip.MustParseAddrPort(raw)) {
			t.Errorf("expected ipPortSet not to match %q", raw)
		}
	}

	for _, bad := range []string{
		"invalid",
		"10.0.0.1",
		"10.0.0.1:70000",
		"192.0.2.0/24,http",
	} {
		if _, err := newIPPortSet([]string{bad}); err == nil {
			t.Errorf("expected error for invalid ipPortSet member %q", bad)
		}
	}
}

func TestIfaceSetValidation(t *testing.T) {
	s, err := newIfaceSet([]string{"eth0", "wg0"})
	if err != nil {
		t.Fatalf("newIfaceSet: %v", err)
	}
	if !s.match("eth0") || s.match("lo") {
		t.Fatal("unexpected ifaceSet match result")
	}
	for _, bad := range []string{"", "too-long-iface-name", "eth/0", "eth 0"} {
		if _, err := newIfaceSet([]string{bad}); err == nil {
			t.Errorf("expected error for invalid iface %q", bad)
		}
	}
}

func TestMetaEqual(t *testing.T) {
	tests := []struct {
		name string
		a, b any
		want bool
	}{
		{"nil nil", nil, nil, true},
		{"nil non-nil", nil, 1, false},
		{"string eq", "a", "a", true},
		{"string neq", "a", "b", false},
		{"bool eq", true, true, true},
		{"int eq", 7, 7, true},
		{"int vs int64", 7, int64(7), true},
		{"int8 vs uint32", int8(7), uint32(7), true},
		{"uint64 vs int", uint64(7), 7, true},
		{"neg int vs uint", int64(-1), uint64(1), false},
		{"uint vs neg int", uint64(1), int64(-1), false},
		{"float32 vs float64", float32(1.5), float64(1.5), true},
		{"float vs int", float64(1), 1, false},
		{"bytes eq", []byte("hi"), []byte("hi"), true},
		{"bytes neq", []byte("hi"), []byte("no"), false},
		{"slice deep eq", []string{"a", "b"}, []string{"a", "b"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := metaEqual(tt.a, tt.b); got != tt.want {
				t.Errorf("metaEqual(%#v, %#v) = %v; want %v", tt.a, tt.b, got, tt.want)
			}
		})
	}
}

func TestIPSetNoDeadTrieNodesOnBroadAfterNarrow(t *testing.T) {
	broadFirst, err := newIPSet([]string{"10.0.0.0/8", "10.1.0.0/16", "2001:db8::/32", "2001:db8:1::/48"})
	if err != nil {
		t.Fatalf("newIPSet broadFirst: %v", err)
	}
	narrowFirst, err := newIPSet([]string{"10.1.0.0/16", "10.0.0.0/8", "2001:db8:1::/48", "2001:db8::/32"})
	if err != nil {
		t.Fatalf("newIPSet narrowFirst: %v", err)
	}
	if len(narrowFirst.v4Trie) != len(broadFirst.v4Trie) {
		t.Fatalf("v4Trie len = %d; want %d (no dead nodes)", len(narrowFirst.v4Trie), len(broadFirst.v4Trie))
	}
	if len(narrowFirst.v6Trie) != len(broadFirst.v6Trie) {
		t.Fatalf("v6Trie len = %d; want %d (no dead nodes)", len(narrowFirst.v6Trie), len(broadFirst.v6Trie))
	}
}
