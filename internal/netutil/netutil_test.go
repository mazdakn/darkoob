package netutil_test

import (
	"net/netip"
	"testing"

	"github.com/mazdakn/darkoob/internal/netutil"
)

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
