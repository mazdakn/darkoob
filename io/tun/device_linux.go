//go:build linux

package tun

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

type linuxTUN struct {
	file *os.File
}

func ensureTunDeviceNode() error {
	if _, err := os.Stat("/dev/net/tun"); err == nil {
		return nil
	}
	if err := os.MkdirAll("/dev/net", 0o755); err != nil {
		return err
	}
	dev := int(unix.Mkdev(10, 200))
	if err := unix.Mknod("/dev/net/tun", unix.S_IFCHR|0o666, dev); err != nil && err != unix.EEXIST {
		return err
	}
	return nil
}

func openTUN(iface string, mtu int) (tunDevice, string, error) {
	if err := ensureTunDeviceNode(); err != nil {
		return nil, "", fmt.Errorf("ensure /dev/net/tun: %w", err)
	}

	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, "", fmt.Errorf("open /dev/net/tun: %w", err)
	}

	ifr, err := unix.NewIfreq(iface)
	if err != nil {
		_ = unix.Close(fd)
		return nil, "", fmt.Errorf("invalid interface name %q: %w", iface, err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)

	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return nil, "", fmt.Errorf("TUNSETIFF %q: %w", iface, err)
	}
	actualName := ifr.Name()

	if mtu > 0 {
		if err := setInterfaceMTU(actualName, mtu); err != nil {
			_ = unix.Close(fd)
			return nil, "", err
		}
	}

	file := os.NewFile(uintptr(fd), "/dev/net/tun")
	return &linuxTUN{file: file}, actualName, nil
}

func setInterfaceMTU(iface string, mtu int) error {
	sockFD, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open socket for mtu: %w", err)
	}
	defer func() { _ = unix.Close(sockFD) }()

	ifr, err := unix.NewIfreq(iface)
	if err != nil {
		return fmt.Errorf("prepare mtu ifreq %q: %w", iface, err)
	}
	ifr.SetUint32(uint32(mtu))

	if err := unix.IoctlIfreq(sockFD, unix.SIOCSIFMTU, ifr); err != nil {
		return fmt.Errorf("SIOCSIFMTU %q=%d: %w", iface, mtu, err)
	}
	return nil
}

func (d *linuxTUN) readPacket(buf []byte) (int, error) {
	return d.file.Read(buf)
}

func (d *linuxTUN) writePacket(buf []byte) error {
	_, err := d.file.Write(buf)
	return err
}

func (d *linuxTUN) wake() {
	_ = d.file.SetReadDeadline(time.Now())
}

func (d *linuxTUN) Close() error {
	_ = d.file.SetReadDeadline(time.Now())
	return d.file.Close()
}
