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
