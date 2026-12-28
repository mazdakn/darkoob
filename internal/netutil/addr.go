package netutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// DeadlineFile wraps an *os.File with deadline-unblocking ResetDeadline, Wake,
// and Close methods shared by Linux L3 packet readers (afpacket, tun).
type DeadlineFile struct {
	File *os.File
}

// ResetDeadline clears any prior read deadline on the underlying file.
func (d *DeadlineFile) ResetDeadline() { _ = d.File.SetReadDeadline(time.Time{}) }

// Wake unblocks any goroutine currently blocked in Read on the underlying file.
func (d *DeadlineFile) Wake() { _ = d.File.SetReadDeadline(time.Now()) }

// Close wakes blocked readers and closes the underlying file.
func (d *DeadlineFile) Close() error {
	d.Wake()
	return d.File.Close()
}

// WakeOnCancel clears any prior read deadline via reset, then schedules wake to
// run when ctx is canceled. The returned cleanup function is idempotent and
// blocks until any in-flight wake call has completed, preventing a delayed
// wakeup from racing with a subsequent Run restart.
func WakeOnCancel(ctx context.Context, reset, wake func()) func() {
	if reset != nil {
		reset()
	}
	if ctx == nil || wake == nil {
		return func() {}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		wake()
	})
	var once sync.Once
	return func() {
		once.Do(func() {
			if !stop() {
				<-done
			}
		})
	}
}

// NormalizeAddrPort unmaps IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
// so address comparisons and map keys remain canonical.
func NormalizeAddrPort(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// ValidateHostPort performs purely syntactic validation of a host:port address
// without DNS lookups or opening sockets.
func ValidateHostPort(addr string, allowEmptyHost, allowZeroPort bool) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address %q: %w", addr, err)
	}
	if !allowEmptyHost && host == "" {
		return fmt.Errorf("invalid address %q: host must not be empty", addr)
	}
	if portStr == "" {
		return fmt.Errorf("invalid address %q: port must not be empty", addr)
	}
	if n, err := strconv.ParseInt(portStr, 10, 64); err == nil {
		minPort := int64(1)
		if allowZeroPort {
			minPort = 0
		}
		if n < minPort || n > 65535 {
			return fmt.Errorf("invalid address %q: port %d out of range [%d, 65535]", addr, n, minPort)
		}
	} else if errors.Is(err, strconv.ErrRange) {
		return fmt.Errorf("invalid address %q: port %q out of range", addr, portStr)
	}
	return nil
}

// maxIfaceNameLen matches Linux IFNAMSIZ (16) minus the trailing NUL terminator.
const (
	maxIfaceNameLen = 15
	MinMTU          = 68
	MaxMTU          = 65535
)

// ValidateMTU checks that a non-zero MTU falls within [MinMTU, MaxMTU].
func ValidateMTU(label string, mtu int) error {
	if mtu != 0 && (mtu < MinMTU || mtu > MaxMTU) {
		return fmt.Errorf("%s mtu must be in [%d, %d], got %d", label, MinMTU, MaxMTU, mtu)
	}
	return nil
}

// ValidateIfaceName checks that name is a syntactically valid Linux network
// interface name (non-empty, <= 15 bytes, no path separators, traversal
// segments, whitespace, or control characters).
func ValidateIfaceName(name string) error {
	if name == "" {
		return fmt.Errorf("interface name must not be empty")
	}
	if len(name) > maxIfaceNameLen {
		return fmt.Errorf("interface name %q exceeds %d bytes", name, maxIfaceNameLen)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("invalid interface name %q", name)
	}
	if strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("interface name %q must not contain path separators", name)
	}
	if strings.IndexFunc(name, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return fmt.Errorf("interface name %q must not contain whitespace or control characters", name)
	}
	return nil
}
