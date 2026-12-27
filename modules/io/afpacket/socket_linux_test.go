//go:build linux

package afpacket

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestIsIPProtocol(t *testing.T) {
	if !isIPProtocol(htons(unix.ETH_P_IP)) {
		t.Error("expected ETH_P_IP to be accepted")
	}
	if !isIPProtocol(htons(unix.ETH_P_IPV6)) {
		t.Error("expected ETH_P_IPV6 to be accepted")
	}
	for _, proto := range []uint16{
		0,
		htons(unix.ETH_P_ARP),
		htons(unix.ETH_P_8021Q),
		htons(unix.ETH_P_ALL),
	} {
		if isIPProtocol(proto) {
			t.Errorf("expected protocol %#04x to be rejected", proto)
		}
	}
}
