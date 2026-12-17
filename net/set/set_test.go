package set

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"github.com/mazdakn/darkoob/net/proto"
)

func TestSetAdd(t *testing.T) {
	s := newSet[string]()

	s.add("foo")
	if !s.exists("foo") {
		t.Error("expected foo to exist in set")
	}
	if s.exists("bar") {
		t.Error("expected bar to not exist in set")
	}
}

func TestSetExists(t *testing.T) {
	s := newSet[string]()

	if s.exists("missing") {
		t.Error("expected missing to not exist in set")
	}

	s.add("present")
	if !s.exists("present") {
		t.Error("expected present to exist in set")
	}
	if s.exists("missing") {
		t.Error("expected missing to not exist in set")
	}
}

func TestEndpointSetMatchEndpoint(t *testing.T) {
	ap := netip.MustParseAddrPort("10.1.2.3:443")
	otherAP := netip.MustParseAddrPort("192.168.1.1:80")

	ipSet := NewIPSet()
	if err := ipSet.Add("10.0.0.0/8"); err != nil {
		t.Fatalf("ipSet.Add: %v", err)
	}
	portSet := NewPortSet()
	if err := portSet.Add(uint16(443)); err != nil {
		t.Fatalf("portSet.Add: %v", err)
	}
	ipPortSet := NewIPPortSet()
	if err := ipPortSet.Add("10.0.0.0/8,443"); err != nil {
		t.Fatalf("ipPortSet.Add: %v", err)
	}
	ifaceSet := NewIfaceSet()
	if err := ifaceSet.Add("eth0"); err != nil {
		t.Fatalf("ifaceSet.Add: %v", err)
	}

	cases := []struct {
		name  string
		set   EndpointSet
		match bool
		ap    netip.AddrPort
		iface string
	}{
		{"ip-hit", ipSet, true, ap, "eth1"},
		{"ip-miss", ipSet, false, otherAP, "eth0"},
		{"port-hit", portSet, true, ap, "eth1"},
		{"port-miss", portSet, false, otherAP, "eth0"},
		{"ipport-hit", ipPortSet, true, ap, "eth1"},
		{"ipport-miss", ipPortSet, false, otherAP, "eth0"},
		{"iface-hit", ifaceSet, true, otherAP, "eth0"},
		{"iface-miss", ifaceSet, false, ap, "eth1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.set.MatchEndpoint(tc.ap, tc.iface); got != tc.match {
				t.Errorf("MatchEndpoint(%v, %q) = %v; want %v", tc.ap, tc.iface, got, tc.match)
			}
		})
	}

	// ProtoSet must not satisfy EndpointSet.
	var ps any = NewProtoSet()
	if _, ok := ps.(EndpointSet); ok {
		t.Error("ProtoSet should not implement EndpointSet")
	}
}

func TestSetsConcurrentAddMatchString(t *testing.T) {
	ipSet := NewIPSet()
	portSet := NewPortSet()
	ipPortSet := NewIPPortSet()
	ifaceSet := NewIfaceSet()
	protoSet := NewProtoSet()

	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 64 {
			_ = ipSet.Add(fmt.Sprintf("10.0.0.%d", i))
			_ = ipSet.Add(fmt.Sprintf("10.1.%d.0/24", i))
			_ = portSet.Add(uint16(1000 + i))
			_ = portSet.Add(fmt.Sprintf("%d-%d", 2000+i, 2005+i))
			_ = ipPortSet.Add(fmt.Sprintf("10.0.0.%d:%d", i, 1000+i))
			_ = ipPortSet.Add(fmt.Sprintf("10.2.%d.0/24,%d-%d", i, 3000+i, 3005+i))
			_ = ifaceSet.Add(fmt.Sprintf("eth%d", i))
			_ = protoSet.Add(proto.Proto(i))
		}
	})
	for range 4 {
		wg.Go(func() {
			for i := range 64 {
				ap := netip.MustParseAddrPort(fmt.Sprintf("10.0.0.%d:%d", i, 1000+i))
				_ = ipSet.Match(ap.Addr())
				_ = portSet.Match(ap.Port())
				_ = ipPortSet.Match(ap)
				_ = ifaceSet.Match(fmt.Sprintf("eth%d", i))
				_ = protoSet.Match(proto.Proto(i))
				if i%16 == 0 {
					_ = ipSet.String()
					_ = portSet.String()
					_ = ipPortSet.String()
					_ = ifaceSet.String()
					_ = protoSet.String()
				}
			}
		})
	}
	wg.Wait()
}
