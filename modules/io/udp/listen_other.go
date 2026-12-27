//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package udp

import "net"

func listenUDPConns(listenAddr string, _ int) ([]*net.UDPConn, error) {
	return listenSingleUDP(listenAddr)
}
