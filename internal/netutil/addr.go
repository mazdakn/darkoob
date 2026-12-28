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
	"syscall"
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

// SetWriteDeadline sets the write deadline on the underlying file.
func (d *DeadlineFile) SetWriteDeadline(t time.Time) error { return d.File.SetWriteDeadline(t) }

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
	if portStr[0] == '+' {
		return fmt.Errorf("invalid address %q: invalid port %q", addr, portStr)
	}
	if n, err := strconv.ParseInt(portStr, 10, 64); err == nil {
		minPort := int64(1)
		if allowZeroPort {
			minPort = 0
		}
		if n < minPort || n > 65535 {
			return fmt.Errorf("invalid address %q: port %d out of range [%d, 65535]", addr, n, minPort)
		}
		return nil
	} else if errors.Is(err, strconv.ErrRange) {
		return fmt.Errorf("invalid address %q: port %q out of range", addr, portStr)
	}
	if !isValidServiceName(portStr) {
		return fmt.Errorf("invalid address %q: invalid port %q", addr, portStr)
	}
	return nil
}

// isValidServiceName validates RFC 6335 §5.1 service names (1-15 ASCII
// letters/digits/hyphens, containing at least one letter, no leading/trailing
// or consecutive hyphens).
func isValidServiceName(s string) bool {
	if len(s) == 0 || len(s) > 15 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	hasLetter := false
	prevHyphen := false
	for i := range len(s) {
		c := s[i]
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			hasLetter = true
			prevHyphen = false
		case c >= '0' && c <= '9':
			prevHyphen = false
		case c == '-':
			if prevHyphen {
				return false
			}
			prevHyphen = true
		default:
			return false
		}
	}
	return hasLetter
}

// IsReadTimeout reports whether err represents a read or accept deadline
// timeout (os.ErrDeadlineExceeded or net.Error.Timeout).
func IsReadTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// IsTransientAcceptErr reports whether err from Accept is a temporary
// resource or peer-abort error that callers should back off and retry.
func IsTransientAcceptErr(err error) bool {
	return errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ECONNRESET)
}

// maxIfaceNameLen matches Linux IFNAMSIZ (16) minus the trailing NUL terminator.
const (
	maxIfaceNameLen    = 15
	MinMTU             = 68
	MaxMTU             = 65535
	MaxReadBufferSize  = 16 << 20 // 16 MiB
	MaxQueueBufferSize = 1_000_000
	MaxWorkers         = 1024
)

// ValidateOptionalRange checks that a non-zero integer setting falls within
// [minVal, maxVal] (when maxVal > 0) or >= minVal (when maxVal <= 0). Zero is
// always accepted to mean "use default".
func ValidateOptionalRange(label, field string, val, minVal, maxVal int) error {
	if val == 0 {
		return nil
	}
	name := field
	if label != "" {
		name = label + " " + field
	}
	if maxVal > 0 {
		if val < minVal || val > maxVal {
			return fmt.Errorf("%s must be in [%d, %d], got %d", name, minVal, maxVal, val)
		}
		return nil
	}
	if val < minVal {
		return fmt.Errorf("%s must be non-negative, got %d", name, val)
	}
	return nil
}

// ValidateMTU checks that a non-zero MTU falls within [MinMTU, MaxMTU].
func ValidateMTU(label string, mtu int) error {
	return ValidateOptionalRange(label, "mtu", mtu, MinMTU, MaxMTU)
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
