//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package udpserver

import (
	"fmt"
	"net"
)

func listenUDPConns(listenAddr string, _ int) ([]*net.UDPConn, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve listen addr %q: %w", listenAddr, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen udp %q: %w", listenAddr, err)
	}
	return []*net.UDPConn{conn}, nil
}
