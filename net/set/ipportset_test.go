package set

import (
	"net/netip"
	"testing"
)

func TestIPPortSetMatch(t *testing.T) {
	s := NewIPPortSet()
	if err := s.Add("10.0.0.0/8,80"); err != nil {
		t.Fatalf("s.Add(10.0.0.0/8,80) unexpected error: %v", err)
	}
	if err := s.Add("192.168.1.10,1024-65535"); err != nil {
		t.Fatalf("s.Add(192.168.1.10,1024-65535) unexpected error: %v", err)
	}
	if err := s.Add("2001:db8::/64,0"); err != nil {
		t.Fatalf("s.Add(2001:db8::/64,0) unexpected error: %v", err)
	}

	if !s.Match(netip.MustParseAddrPort("10.1.2.3:80")) {
		t.Errorf("expected match for 10.1.2.3:80")
	}
	if s.Match(netip.MustParseAddrPort("10.1.2.3:443")) {
		t.Errorf("expected no match for 10.1.2.3:443")
	}
	if !s.Match(netip.MustParseAddrPort("192.168.1.10:8080")) {
		t.Errorf("expected match for 192.168.1.10:8080")
	}
	if !s.Match(netip.MustParseAddrPort("[2001:db8::1]:0")) {
		t.Errorf("expected match for [2001:db8::1]:0")
	}
}

func TestIPPortSetAddAddrPort(t *testing.T) {
	s := NewIPPortSet()
	ap := netip.MustParseAddrPort("10.1.2.3:8080")
	if err := s.Add(ap); err != nil {
		t.Fatalf("s.Add(ap) unexpected error: %v", err)
	}
	if !s.Match(ap) {
		t.Errorf("expected match for 10.1.2.3:8080")
	}
}

func TestIPPortSetAddInvalid(t *testing.T) {
	s := NewIPPortSet()
	if err := s.Add("10.0.0.0/8"); err == nil {
		t.Fatal("s.Add(10.0.0.0/8) expected error, got nil")
	}
	if err := s.Add("10.0.0.0/8,notport"); err == nil {
		t.Fatal("s.Add(10.0.0.0/8,notport) expected error, got nil")
	}
	if err := s.Add(netip.AddrPort{}); err == nil {
		t.Fatal("s.Add(netip.AddrPort{}) expected error, got nil")
	}
	if err := s.Add(42); err == nil {
		t.Fatal("s.Add(42) expected error, got nil")
	}
}

func TestIPPortSetUnmapsIPv4MappedIPv6(t *testing.T) {
	s := NewIPPortSet()
	if err := s.Add("10.0.0.0/8,80-90"); err != nil {
		t.Fatalf("Add CIDR+range: %v", err)
	}
	if err := s.Add("192.168.1.5:443"); err != nil {
		t.Fatalf("Add exact: %v", err)
	}
	if err := s.Add("[::ffff:198.51.100.7]:53"); err != nil {
		t.Fatalf("Add mapped exact: %v", err)
	}

	for _, raw := range []string{
		"[::ffff:10.1.2.3]:85",
		"[::ffff:192.168.1.5]:443",
		"198.51.100.7:53",
	} {
		if !s.Match(netip.MustParseAddrPort(raw)) {
			t.Errorf("expected IPPortSet to match %q", raw)
		}
	}
	if s.Match(netip.MustParseAddrPort("[::ffff:192.168.1.5]:444")) {
		t.Errorf("unexpected match for wrong port")
	}

	zoned := NewIPPortSet()
	if err := zoned.Add("[fe80::1%eth0]:5353"); err != nil {
		t.Fatalf("Add zoned IPv6 addr:port: %v", err)
	}
	if !zoned.Match(netip.MustParseAddrPort("[fe80::1%eth0]:5353")) {
		t.Error("expected zoned IPv6 AddrPort to match itself")
	}
}
