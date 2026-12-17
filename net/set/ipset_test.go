package set

import (
	"net/netip"
	"testing"
)

func TestIPSetAdd(t *testing.T) {
	s := NewIPSet()
	prefix, err := netip.ParsePrefix("10.0.0.0/8")
	if err != nil {
		t.Fatalf("ParsePrefix(10.0.0.0/8) unexpected error: %v", err)
	}
	err = s.Add(prefix)
	if err != nil {
		t.Fatalf("s.Add(prefix) unexpected error: %v", err)
	}
	if !s.Match(netip.MustParseAddr("10.1.2.3")) {
		t.Errorf("expected match for 10.1.2.3")
	}
	if s.Match(netip.MustParseAddr("192.168.0.1")) {
		t.Errorf("expected no match for 192.168.0.1")
	}
}

func TestIPSetAddAddr(t *testing.T) {
	s := NewIPSet()
	addr := netip.MustParseAddr("10.1.2.3")
	if err := s.Add(addr); err != nil {
		t.Fatalf("s.Add(addr) unexpected error: %v", err)
	}
	if !s.Match(addr) {
		t.Errorf("expected match for 10.1.2.3")
	}
}

func TestIPSetAddInvalidPrefixOrAddr(t *testing.T) {
	s := NewIPSet()
	if err := s.Add(netip.Prefix{}); err == nil {
		t.Error("expected error adding invalid netip.Prefix")
	}
	if err := s.Add(netip.Addr{}); err == nil {
		t.Error("expected error adding invalid netip.Addr")
	}
	if err := s.Add("not-a-cidr"); err == nil {
		t.Error("expected error adding invalid CIDR string")
	}
	if err := s.Add(42); err == nil {
		t.Error("expected error adding unsupported type")
	}
}

func TestIPSetAddZeroPrefix(t *testing.T) {
	s := NewIPSet()
	if err := s.Add(netip.MustParsePrefix("0.0.0.0/0")); err != nil {
		t.Fatalf("unexpected error adding zero prefix net: %v", err)
	}
	if !s.Match(netip.MustParseAddr("203.0.113.1")) {
		t.Errorf("expected match for 203.0.113.1")
	}
}

func TestIPSetMatch(t *testing.T) {
	s := NewIPSet()
	if s.Match(netip.MustParseAddr("10.0.0.1")) {
		t.Errorf("expected no match on empty set")
	}

	prefix, err := netip.ParsePrefix("10.0.0.0/8")
	if err != nil {
		t.Fatalf("ParsePrefix(10.0.0.0/8) unexpected error: %v", err)
	}
	if err := s.Add(prefix); err != nil {
		t.Fatalf("s.Add(prefix) unexpected error: %v", err)
	}
	if !s.Match(netip.MustParseAddr("10.0.0.1")) {
		t.Errorf("expected match for 10.0.0.1")
	}
	if s.Match(netip.MustParseAddr("172.16.0.1")) {
		t.Errorf("expected no match for 172.16.0.1")
	}
}

func TestIPSetMatchMultipleNets(t *testing.T) {
	s := NewIPSet()
	net1, err := netip.ParsePrefix("10.0.0.0/8")
	if err != nil {
		t.Fatalf("ParsePrefix(10.0.0.0/8) unexpected error: %v", err)
	}
	net2, err := netip.ParsePrefix("192.168.0.0/16")
	if err != nil {
		t.Fatalf("ParsePrefix(192.168.0.0/16) unexpected error: %v", err)
	}
	if err := s.Add(net1); err != nil {
		t.Fatalf("s.Add(net1) unexpected error: %v", err)
	}
	if err := s.Add(net2); err != nil {
		t.Fatalf("s.Add(net2) unexpected error: %v", err)
	}
	if !s.Match(netip.MustParseAddr("10.1.2.3")) {
		t.Errorf("expected match for 10.1.2.3")
	}
	if !s.Match(netip.MustParseAddr("192.168.1.1")) {
		t.Errorf("expected match for 192.168.1.1")
	}
	if s.Match(netip.MustParseAddr("172.16.0.1")) {
		t.Errorf("expected no match for 172.16.0.1")
	}
}

func TestIPSetStringOneNet(t *testing.T) {
	s := NewIPSet()
	prefix, err := netip.ParsePrefix("10.0.0.0/8")
	if err != nil {
		t.Fatalf("ParsePrefix(10.0.0.0/8) unexpected error: %v", err)
	}
	if err := s.Add(prefix); err != nil {
		t.Fatalf("s.Add(prefix) unexpected error: %v", err)
	}
	if got := s.String(); got != "10.0.0.0/8" {
		t.Errorf("s.String() = %q; want 10.0.0.0/8", got)
	}
}

func TestIPSetStringMultipleNets(t *testing.T) {
	s := NewIPSet()
	net1, err := netip.ParsePrefix("192.168.0.0/16")
	if err != nil {
		t.Fatalf("ParsePrefix(192.168.0.0/16) unexpected error: %v", err)
	}
	net2, err := netip.ParsePrefix("10.0.0.0/8")
	if err != nil {
		t.Fatalf("ParsePrefix(10.0.0.0/8) unexpected error: %v", err)
	}
	if err := s.Add(net1); err != nil {
		t.Fatalf("s.Add(net1) unexpected error: %v", err)
	}
	if err := s.Add(net2); err != nil {
		t.Fatalf("s.Add(net2) unexpected error: %v", err)
	}
	if got := s.String(); got != "{10.0.0.0/8,192.168.0.0/16}" {
		t.Errorf("s.String() = %q; want {10.0.0.0/8,192.168.0.0/16}", got)
	}
}

func TestIPSetAddSingleIP(t *testing.T) {
	s := NewIPSet()
	if err := s.Add("10.0.0.1"); err != nil {
		t.Fatalf("s.Add(10.0.0.1) unexpected error: %v", err)
	}
	if err := s.Add("2001:db8::1"); err != nil {
		t.Fatalf("s.Add(2001:db8::1) unexpected error: %v", err)
	}

	if !s.Match(netip.MustParseAddr("10.0.0.1")) {
		t.Errorf("expected match for 10.0.0.1")
	}
	if s.Match(netip.MustParseAddr("10.0.0.2")) {
		t.Errorf("expected no match for 10.0.0.2")
	}
	if !s.Match(netip.MustParseAddr("2001:db8::1")) {
		t.Errorf("expected match for 2001:db8::1")
	}
	if s.Match(netip.MustParseAddr("2001:db8::2")) {
		t.Errorf("expected no match for 2001:db8::2")
	}
}

func TestParseCIDROrIP(t *testing.T) {
	t.Run("valid CIDRs", func(t *testing.T) {
		ipnet, err := parseCIDROrIP("10.0.0.0/8")
		if err != nil {
			t.Fatalf("parseCIDROrIP(10.0.0.0/8) unexpected error: %v", err)
		}
		if got := ipnet.String(); got != "10.0.0.0/8" {
			t.Errorf("ipnet.String() = %q; want 10.0.0.0/8", got)
		}

		ipnet6, err := parseCIDROrIP("2001:db8::/32")
		if err != nil {
			t.Fatalf("parseCIDROrIP(2001:db8::/32) unexpected error: %v", err)
		}
		if got := ipnet6.String(); got != "2001:db8::/32" {
			t.Errorf("ipnet6.String() = %q; want 2001:db8::/32", got)
		}
	})

	t.Run("valid single IPs", func(t *testing.T) {
		ipnet4, err := parseCIDROrIP("192.168.1.1")
		if err != nil {
			t.Fatalf("parseCIDROrIP(192.168.1.1) unexpected error: %v", err)
		}
		if got := ipnet4.String(); got != "192.168.1.1/32" {
			t.Errorf("ipnet4.String() = %q; want 192.168.1.1/32", got)
		}
		if ipnet4.Bits() != 32 {
			t.Errorf("ipnet4.Bits() = %d; want 32", ipnet4.Bits())
		}

		ipnet6, err := parseCIDROrIP("2001:db8::1")
		if err != nil {
			t.Fatalf("parseCIDROrIP(2001:db8::1) unexpected error: %v", err)
		}
		if got := ipnet6.String(); got != "2001:db8::1/128" {
			t.Errorf("ipnet6.String() = %q; want 2001:db8::1/128", got)
		}
		if ipnet6.Bits() != 128 {
			t.Errorf("ipnet6.Bits() = %d; want 128", ipnet6.Bits())
		}
	})

	t.Run("invalid inputs", func(t *testing.T) {
		invalidInputs := []string{
			"invalid-ip",
			"256.256.256.256",
			"10.0.0.0/33",
			"not-an-ip/24",
		}
		for _, input := range invalidInputs {
			if _, err := parseCIDROrIP(input); err == nil {
				t.Errorf("expected error for input %q, got nil", input)
			}
		}
	})
}

func TestIPSetUnmapsIPv4MappedIPv6(t *testing.T) {
	s := NewIPSet()
	if err := s.Add("10.0.0.0/8"); err != nil {
		t.Fatalf("Add CIDR: %v", err)
	}
	if err := s.Add("192.168.1.5"); err != nil {
		t.Fatalf("Add single IP: %v", err)
	}
	if err := s.Add("::ffff:172.16.0.0/112"); err != nil {
		t.Fatalf("Add mapped CIDR: %v", err)
	}
	if err := s.Add("::ffff:198.51.100.7"); err != nil {
		t.Fatalf("Add mapped single IP: %v", err)
	}

	for _, raw := range []string{
		"::ffff:10.1.2.3",
		"::ffff:192.168.1.5",
		"172.16.9.9",
		"::ffff:172.16.9.9",
		"198.51.100.7",
	} {
		if !s.Match(netip.MustParseAddr(raw)) {
			t.Errorf("expected IPSet to match %q", raw)
		}
	}
	if s.Match(netip.MustParseAddr("::ffff:203.0.113.1")) {
		t.Errorf("unexpected match for ::ffff:203.0.113.1")
	}

	// Zoned IPv6 link-local addresses must match themselves and CIDR prefixes.
	zoned := NewIPSet()
	if err := zoned.Add("fe80::1%eth0"); err != nil {
		t.Fatalf("Add zoned IPv6: %v", err)
	}
	if err := zoned.Add("fe80::/10"); err != nil {
		t.Fatalf("Add fe80::/10: %v", err)
	}
	if !zoned.Match(netip.MustParseAddr("fe80::1%eth0")) {
		t.Error("expected zoned IPv6 address to match itself")
	}
	if !zoned.Match(netip.MustParseAddr("fe80::2%wlan0")) {
		t.Error("expected zoned IPv6 address to match link-local CIDR")
	}
}
