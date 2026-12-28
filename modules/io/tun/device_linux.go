//go:build linux

package tun

import (
	"fmt"
	"net"
	"net/netip"
	"os"

	"golang.org/x/sys/unix"

	"github.com/mazdakn/darkoob/internal/netutil"
)

type linuxTUN struct {
	netutil.DeadlineFile
}

func ensureTunDeviceNode() error {
	var st unix.Stat_t
	if err := unix.Lstat("/dev/net/tun", &st); err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFCHR {
			return fmt.Errorf("/dev/net/tun is not a character device")
		}
		rdev := uint64(st.Rdev)
		if unix.Major(rdev) != 10 || unix.Minor(rdev) != 200 {
			return fmt.Errorf("/dev/net/tun has unexpected device numbers %d:%d (want 10:200)", unix.Major(rdev), unix.Minor(rdev))
		}
		return nil
	} else if err != unix.ENOENT {
		return err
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

func openTUN(iface string, mtu int, addr netip.Prefix, up bool) (tunDevice, string, error) {
	if err := ensureTunDeviceNode(); err != nil {
		return nil, "", fmt.Errorf("ensure /dev/net/tun: %w", err)
	}

	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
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

	if err := configureInterface(actualName, mtu, addr, up); err != nil {
		_ = unix.Close(fd)
		return nil, "", err
	}

	file := os.NewFile(uintptr(fd), "/dev/net/tun")
	return &linuxTUN{DeadlineFile: netutil.DeadlineFile{File: file}}, actualName, nil
}

func doIfreq(fd int, req uint, iface, op string, setup func(*unix.Ifreq) error) error {
	ifr, err := unix.NewIfreq(iface)
	if err != nil {
		return fmt.Errorf("prepare %s ifreq %q: %w", op, iface, err)
	}
	if err := setup(ifr); err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, req, ifr); err != nil {
		return fmt.Errorf("%s %q: %w", op, iface, err)
	}
	return nil
}

func configureInterface(iface string, mtu int, addr netip.Prefix, up bool) error {
	sockFD, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open interface config socket: %w", err)
	}
	defer func() { _ = unix.Close(sockFD) }()

	if err := doIfreq(sockFD, unix.SIOCSIFMTU, iface, fmt.Sprintf("SIOCSIFMTU=%d", mtu), func(ifr *unix.Ifreq) error {
		ifr.SetUint32(uint32(mtu))
		return nil
	}); err != nil {
		return err
	}

	if addr.IsValid() {
		addrBytes := addr.Addr().As4()
		if err := doIfreq(sockFD, unix.SIOCSIFADDR, iface, fmt.Sprintf("SIOCSIFADDR=%s", addr.Addr()), func(ifr *unix.Ifreq) error {
			if err := ifr.SetInet4Addr(addrBytes[:]); err != nil {
				return fmt.Errorf("set ipv4 addr %q: %w", addr, err)
			}
			return nil
		}); err != nil {
			return err
		}

		mask := net.CIDRMask(addr.Bits(), 32)
		if err := doIfreq(sockFD, unix.SIOCSIFNETMASK, iface, fmt.Sprintf("SIOCSIFNETMASK=/%d", addr.Bits()), func(ifr *unix.Ifreq) error {
			if err := ifr.SetInet4Addr(mask); err != nil {
				return fmt.Errorf("set ipv4 netmask /%d: %w", addr.Bits(), err)
			}
			return nil
		}); err != nil {
			return err
		}
	}

	if up || addr.IsValid() {
		if err := doIfreq(sockFD, unix.SIOCSIFFLAGS, iface, fmt.Sprintf("SIOCSIFFLAGS(up=%v)", up), func(ifr *unix.Ifreq) error {
			if err := unix.IoctlIfreq(sockFD, unix.SIOCGIFFLAGS, ifr); err != nil {
				return fmt.Errorf("SIOCGIFFLAGS %q: %w", iface, err)
			}
			flags := ifr.Uint16()
			if up {
				flags |= unix.IFF_UP
			} else {
				// SIOCSIFADDR implicitly brings an interface UP on Linux; clear
				// IFF_UP so Up: false is respected.
				flags &^= unix.IFF_UP
			}
			ifr.SetUint16(flags)
			return nil
		}); err != nil {
			return err
		}
	}

	return nil
}

func (d *linuxTUN) readPacket(buf []byte) (int, error) {
	return d.File.Read(buf)
}

func (d *linuxTUN) writePacket(buf []byte) error {
	_, err := d.File.Write(buf)
	return err
}
