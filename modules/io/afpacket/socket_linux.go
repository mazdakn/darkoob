//go:build linux

package afpacket

import (
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/mazdakn/darkoob/internal/netutil"
)

type linuxSocket struct {
	netutil.DeadlineFile
	rawConn syscall.RawConn
	rawAddr unix.RawSockaddrLinklayer
}

var (
	ethPIP   = htons(unix.ETH_P_IP)
	ethPIPv6 = htons(unix.ETH_P_IPV6)
)

const (
	// Linux cBPF ancillary load offset for ntohs(skb->protocol):
	// SKF_AD_OFF (-0x1000) + SKF_AD_PROTOCOL (0).
	bpfAncillaryProtocol uint32 = 0xfffff000
)

// ipOnlyBPFFilter drops non-IP L2 frames (such as ARP or LLDP) in the kernel
// before they wake userspace. Using SKF_AD_PROTOCOL works on AF_PACKET
// SOCK_DGRAM sockets across Ethernet, loopback, TUN, and "any" captures, and
// returning MaxUint32 avoids truncating packets before MSG_TRUNC reports
// origLen.
var ipOnlyBPFFilter = []unix.SockFilter{
	// A = ntohs(skb->protocol)
	{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: bpfAncillaryProtocol},
	// if A == ETH_P_IP -> accept
	{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, Jf: 0, K: unix.ETH_P_IP},
	// if A == ETH_P_IPV6 -> accept, else drop
	{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: unix.ETH_P_IPV6},
	// accept full packet
	{Code: unix.BPF_RET | unix.BPF_K, K: math.MaxUint32},
	// drop
	{Code: unix.BPF_RET | unix.BPF_K, K: 0},
}

func attachIPFilter(fd int) error {
	fprog := unix.SockFprog{
		Len:    uint16(len(ipOnlyBPFFilter)),
		Filter: &ipOnlyBPFFilter[0],
	}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog)
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

func isIPProtocol(proto uint16) bool {
	return proto == ethPIP || proto == ethPIPv6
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

	// Open with protocol 0 so no frames are queued before the kernel BPF
	// filter is attached and the socket is bound to the target interface.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open AF_PACKET SOCK_DGRAM: %w", err)
	}

	if err := attachIPFilter(fd); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("attach IP BPF filter: %w", err)
	}

	addr := unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ALL),
		Ifindex:  ifIndex,
	}
	if err := unix.Bind(fd, &addr); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("bind interface %q (ifindex %d): %w", iface, ifIndex, err)
	}

	file := os.NewFile(uintptr(fd), "afpacket-dgram")
	rawConn, err := file.SyscallConn()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("afpacket syscall conn: %w", err)
	}

	return &linuxSocket{
		DeadlineFile: netutil.DeadlineFile{File: file},
		rawConn:      rawConn,
	}, nil
}

func (s *linuxSocket) readPacket(buf []byte) (int, uint32, int, error) {
	var (
		n       int
		addrLen uint32
		recvErr error
	)
	var bufPtr unsafe.Pointer
	if len(buf) > 0 {
		bufPtr = unsafe.Pointer(unsafe.SliceData(buf))
	}
	readErr := s.rawConn.Read(func(sfd uintptr) bool {
		for {
			addrLen = unix.SizeofSockaddrLinklayer
			r1, _, errno := unix.Syscall6(
				unix.SYS_RECVFROM,
				sfd,
				uintptr(bufPtr),
				uintptr(len(buf)),
				uintptr(unix.MSG_TRUNC),
				uintptr(unsafe.Pointer(&s.rawAddr)),
				uintptr(unsafe.Pointer(&addrLen)),
			)
			if errno == unix.EINTR {
				continue
			}
			if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
				return false
			}
			if errno != 0 {
				recvErr = errno
			} else {
				n = int(r1)
				recvErr = nil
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
	const minLinklayerAddrLen = uint32(unsafe.Offsetof(unix.RawSockaddrLinklayer{}.Addr))
	if addrLen >= minLinklayerAddrLen && s.rawAddr.Family == unix.AF_PACKET {
		if !isIPProtocol(s.rawAddr.Protocol) {
			return 0, 0, 0, nil
		}
		ifIndex = int(s.rawAddr.Ifindex)
	}
	return capLen, uint32(n), ifIndex, nil
}
