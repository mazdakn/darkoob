//go:build linux

package afpacket

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type linuxSocket struct {
	file    *os.File
	rawConn syscall.RawConn
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

func isIPProtocol(proto uint16) bool {
	return proto == htons(unix.ETH_P_IP) || proto == htons(unix.ETH_P_IPV6)
}

func openSocket(iface string) (packetSource, error) {
	ifIndex := 0
	if iface != defaultInterface {
		netIface, err := net.InterfaceByName(iface)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", iface, err)
		}
		ifIndex = netIface.Index
	}

	protoAll := htons(unix.ETH_P_ALL)
	openProto := int(protoAll)
	if ifIndex > 0 {
		// Open with protocol 0 before binding to a specific interface so frames
		// from other interfaces are not queued prior to unix.Bind.
		openProto = 0
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, openProto)
	if err != nil {
		return nil, fmt.Errorf("open AF_PACKET SOCK_DGRAM: %w", err)
	}

	if ifIndex > 0 {
		addr := unix.SockaddrLinklayer{
			Protocol: protoAll,
			Ifindex:  ifIndex,
		}
		if err := unix.Bind(fd, &addr); err != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("bind interface %q (ifindex %d): %w", iface, ifIndex, err)
		}
	}

	file := os.NewFile(uintptr(fd), "afpacket-dgram")
	rawConn, err := file.SyscallConn()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("afpacket syscall conn: %w", err)
	}

	return &linuxSocket{
		file:    file,
		rawConn: rawConn,
	}, nil
}

func (s *linuxSocket) readPacket(buf []byte) (int, uint32, int, error) {
	var (
		n       int
		from    unix.Sockaddr
		recvErr error
	)
	readErr := s.rawConn.Read(func(sfd uintptr) bool {
		for {
			n, from, recvErr = unix.Recvfrom(int(sfd), buf, unix.MSG_TRUNC)
			if recvErr == unix.EINTR {
				continue
			}
			if recvErr == unix.EAGAIN || recvErr == unix.EWOULDBLOCK {
				return false
			}
			return true
		}
	})
	if readErr != nil {
		return 0, 0, 0, readErr
	}
	if recvErr != nil {
		return 0, 0, 0, recvErr
	}
	if n <= 0 {
		return 0, 0, 0, nil
	}

	capLen := min(n, len(buf))
	ifIndex := 0
	if sll, ok := from.(*unix.SockaddrLinklayer); ok {
		if !isIPProtocol(sll.Protocol) {
			return 0, 0, 0, nil
		}
		ifIndex = sll.Ifindex
	}
	return capLen, uint32(n), ifIndex, nil
}

func (s *linuxSocket) resetDeadline() {
	_ = s.file.SetReadDeadline(time.Time{})
}

func (s *linuxSocket) wake() {
	_ = s.file.SetReadDeadline(time.Now())
}

func (s *linuxSocket) Close() error {
	_ = s.file.SetReadDeadline(time.Now())
	return s.file.Close()
}
