//go:build linux

package afpacket

import (
	"net"
	"testing"
	"time"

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

func TestAttachIPBPFFilter(t *testing.T) {
	// Verify the Linux kernel BPF verifier accepts ipOnlyBPFFilter and passes
	// real IPv4 packets through intact without requiring CAP_NET_RAW.
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer func() { _ = conn.Close() }()

	rc, err := conn.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var attachErr error
	if err := rc.Control(func(fd uintptr) {
		attachErr = attachIPFilter(int(fd))
	}); err != nil {
		t.Fatalf("Control: %v", err)
	}
	if attachErr != nil {
		t.Fatalf("attachIPFilter rejected by kernel: %v", attachErr)
	}

	sender, err := net.DialUDP("udp4", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer func() { _ = sender.Close() }()
	if _, err := sender.Write([]byte("bpf-ok")); err != nil {
		t.Fatalf("Write: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("ReadFromUDP after attaching IP BPF filter: %v", err)
	}
	if string(buf[:n]) != "bpf-ok" {
		t.Fatalf("received %q; want bpf-ok", buf[:n])
	}
}
