//go:build !linux

package tun

import (
	"fmt"
	"net/netip"
)

func openTUN(string, int, netip.Prefix, bool) (tunDevice, string, error) {
	return nil, "", fmt.Errorf("modules/io/tun is only supported on Linux")
}
