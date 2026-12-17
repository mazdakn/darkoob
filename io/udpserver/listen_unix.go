//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package udpserver

import (
	"context"
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func listenUDPConns(listenAddr string, workers int) ([]*net.UDPConn, error) {
	if workers <= 1 {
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

	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
					sockErr = fmt.Errorf("setsockopt SO_REUSEADDR: %w", err)
					return
				}
				if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
					sockErr = fmt.Errorf("setsockopt SO_REUSEPORT: %w", err)
					return
				}
			}); err != nil {
				return err
			}
			return sockErr
		},
	}

	conns := make([]*net.UDPConn, 0, workers)
	closeAll := func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}

	// Bind worker 0 first so ephemeral ":0" ports resolve once and all remaining
	// workers bind to the exact same local address:port.
	bindAddr := listenAddr
	for i := range workers {
		pc, err := lc.ListenPacket(context.Background(), "udp", bindAddr)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("listen udp %q (worker %d): %w", bindAddr, i, err)
		}
		udpConn, ok := pc.(*net.UDPConn)
		if !ok {
			_ = pc.Close()
			closeAll()
			return nil, fmt.Errorf("listen udp %q: unexpected packet conn type %T", bindAddr, pc)
		}
		if i == 0 {
			bindAddr = udpConn.LocalAddr().String()
		}
		conns = append(conns, udpConn)
	}
	return conns, nil
}
