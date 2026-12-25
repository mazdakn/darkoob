package starlark

import (
	"net/netip"
	"testing"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/net/proto"
)

func TestTupleAttrAndDecision(t *testing.T) {
	src := netip.MustParseAddrPort("10.0.0.1:1234")
	dst := netip.MustParseAddrPort("10.0.0.2:80")

	for name, want := range map[string]starlark.Value{
		"proto":    starlark.String("udp"),
		"src":      starlark.String("10.0.0.1:1234"),
		"src_ip":   starlark.String("10.0.0.1"),
		"src_port": starlark.MakeInt(1234),
		"dst":      starlark.String("10.0.0.2:80"),
		"dst_ip":   starlark.String("10.0.0.2"),
		"dst_port": starlark.MakeInt(80),
	} {
		got, ok := tupleAttr(name, proto.UDP, src, dst)
		if !ok || got != want {
			t.Errorf("tupleAttr(%q) = (%v, %v); want (%v, true)", name, got, ok, want)
		}
	}
	if _, ok := tupleAttr("unknown", proto.UDP, src, dst); ok {
		t.Fatal("expected unknown attr to return false")
	}
	if got, ok := tupleAttr("src", proto.UDP, netip.AddrPort{}, dst); !ok || got != starlark.String("") {
		t.Errorf("invalid src tupleAttr = (%v, %v); want empty string", got, ok)
	}

	allow := decision{label: "Allow", allow: true}
	deny := decision{label: "Deny", allow: false}
	if ok, err := evalDecision("test", allow, "ALLOW, DENY"); err != nil || !ok {
		t.Fatalf("evalDecision(allow) = (%v, %v)", ok, err)
	}
	if ok, err := evalDecision("test", deny, "ALLOW, DENY"); err != nil || ok {
		t.Fatalf("evalDecision(deny) = (%v, %v)", ok, err)
	}
	if ok, err := evalDecision("test", starlark.None, "ALLOW, DENY"); err != nil || !ok {
		t.Fatalf("evalDecision(None) = (%v, %v)", ok, err)
	}
	if ok, err := evalDecision("test", starlark.False, "ALLOW, DENY"); err != nil || ok {
		t.Fatalf("evalDecision(False) = (%v, %v)", ok, err)
	}
	if _, err := evalDecision("test", starlark.MakeInt(1), "ALLOW, DENY"); err == nil {
		t.Fatal("expected error for invalid decision return type")
	}
}
