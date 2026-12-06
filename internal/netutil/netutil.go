// Package netutil provides small networking helpers shared across darkoob I/O
// packages.
package netutil

import "net/netip"

// NormalizeAddrPort unmaps IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
// so address comparisons and map keys remain canonical.
func NormalizeAddrPort(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}
