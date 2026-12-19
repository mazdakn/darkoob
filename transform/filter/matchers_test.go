package filter

import (
	"net/netip"
	"testing"

	"github.com/mazdakn/darkoob/net/proto"
)

func TestProtoSet(t *testing.T) {
	ps := newProtoSet([]proto.Proto{proto.TCP, proto.UDP, proto.Proto(255)})
	for _, want := range []proto.Proto{proto.TCP, proto.UDP, proto.Proto(255)} {
		if !ps.match(want) {
			t.Errorf("protoSet should match %v", want)
		}
	}
	for _, reject := range []proto.Proto{proto.ICMP, proto.ICMPv6, proto.Proto(0)} {
		if ps.match(reject) {
			t.Errorf("protoSet should not match %v", reject)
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
}

func TestIPPortSet(t *testing.T) {
	s, err := newIPPortSet([]string{
		"10.0.0.1:80",
		"[::ffff:10.0.0.2]:443",
		"192.0.2.0/24,http",
		"198.51.100.0/24,1000-1010",
		"2001:db8::/32,53",
	})
	if err != nil {
		t.Fatalf("newIPPortSet: %v", err)
	}

	for _, raw := range []string{
		"10.0.0.1:80",
		"[::ffff:10.0.0.1]:80",
		"10.0.0.2:443",
		"192.0.2.55:80",
		"198.51.100.9:1000",
		"198.51.100.9:1010",
		"[2001:db8::1]:53",
	} {
		if !s.match(netip.MustParseAddrPort(raw)) {
			t.Errorf("expected ipPortSet to match %q", raw)
		}
	}
	for _, raw := range []string{
		"10.0.0.1:81",
		"192.0.2.55:443",
		"198.51.100.9:1011",
		"[2001:db8::1]:54",
	} {
		if s.match(netip.MustParseAddrPort(raw)) {
			t.Errorf("expected ipPortSet not to match %q", raw)
		}
	}

	for _, bad := range []string{
		"invalid",
		"10.0.0.1,80,90",
		"badip,80",
		"10.0.0.1,badport",
		"10.0.0.1,200-100",
		"10.0.0.1,70000",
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
