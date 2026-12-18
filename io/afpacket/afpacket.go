// Package afpacket provides a Linux AF_PACKET (SOCK_DGRAM, Raw IP L3) Input I/O
// module for darkoob. Captured IPv4/IPv6 packets are decoded into darkoob
// Packets so existing transformers (such as transform/filter) work out of the
// box, while preserving raw wire bytes and capture metadata in Packet.Meta for
// downstream sinks like io/pcap.
package afpacket

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/module"
)

const (
	defaultInterface     = "any"
	defaultSnapLen       = 65535
	ifaceCacheTTL        = 30 * time.Second
	maxIfaceCacheEntries = 256
)

type ifaceCacheEntry struct {
	name      string
	expiresAt time.Time
}

// LinkTypeRaw is the libpcap LINKTYPE/DLT value for Raw IP (IPv4/IPv6 without
// link-layer headers), matching AF_PACKET SOCK_DGRAM captures.
const LinkTypeRaw = netutil.LinkTypeRaw

// Option configures a Capture input.
type Option func(*config) error

type config struct {
	name       string
	iface      string
	snapLen    int
	maxPackets int
	logger     *slog.Logger
	src        packetSource
}

// WithName sets the module name returned by Capture.Name.
func WithName(name string) Option {
	return func(c *config) error {
		if name == "" {
			return fmt.Errorf("afpacket name must not be empty")
		}
		c.name = name
		return nil
	}
}

// WithInterface sets the network interface to capture on (e.g. "eth0", "wg0",
// or "any"). Defaults to "any".
func WithInterface(iface string) Option {
	return func(c *config) error {
		if iface == "" {
			return fmt.Errorf("afpacket interface must not be empty")
		}
		c.iface = iface
		return nil
	}
}

// WithSnapLen sets the maximum number of bytes captured per packet.
// Defaults to 65535.
func WithSnapLen(n int) Option {
	return func(c *config) error {
		if n <= 0 {
			return fmt.Errorf("afpacket snaplen must be positive, got %d", n)
		}
		c.snapLen = n
		return nil
	}
}

// WithMaxPackets stops capture cleanly after emitting n packets (0 = unlimited).
func WithMaxPackets(n int) Option {
	return func(c *config) error {
		if n < 0 {
			return fmt.Errorf("afpacket max_packets must be non-negative, got %d", n)
		}
		c.maxPackets = n
		return nil
	}
}

// WithLogger sets the structured logger for the Capture input.
func WithLogger(logger *slog.Logger) Option {
	return func(c *config) error {
		if logger != nil {
			c.logger = logger
		}
		return nil
	}
}

type packetSource interface {
	readPacket(buf []byte) (capLen int, origLen uint32, ifIndex int, err error)
	resetDeadline()
	wake()
	Close() error
}

// Capture is a Raw IP L3 AF_PACKET Input I/O module.
type Capture struct {
	name       string
	iface      string
	snapLen    int
	maxPackets int
	logger     *slog.Logger
	src        packetSource

	ifaceCacheMu sync.Mutex
	ifaceCache   map[int]ifaceCacheEntry
	closeOnce    sync.Once
}

var (
	_ module.Input = (*Capture)(nil)
	_ io.Closer    = (*Capture)(nil)
)

// New opens and binds a Linux AF_PACKET SOCK_DGRAM socket (or adopts an
// injected test source) and returns a ready-to-run Capture input.
func New(opts ...Option) (*Capture, error) {
	cfg := config{
		name:    "afpacket",
		iface:   defaultInterface,
		snapLen: defaultSnapLen,
		logger:  slog.Default(),
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("afpacket option must not be nil")
		}
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}

	src := cfg.src
	if src == nil {
		var err error
		src, err = openSocket(cfg.iface)
		if err != nil {
			return nil, fmt.Errorf("afpacket %q: %w", cfg.name, err)
		}
	}

	return &Capture{
		name:       cfg.name,
		iface:      cfg.iface,
		snapLen:    cfg.snapLen,
		maxPackets: cfg.maxPackets,
		logger:     cfg.logger,
		src:        src,
		ifaceCache: make(map[int]ifaceCacheEntry),
	}, nil
}

// Name returns the module name.
func (c *Capture) Name() string {
	return c.name
}

// Interface returns the configured interface name (or "any").
func (c *Capture) Interface() string {
	return c.iface
}

// SnapLen returns the configured snapshot length in bytes.
func (c *Capture) SnapLen() int {
	return c.snapLen
}

// Status returns the capture's startup log message and attributes.
func (c *Capture) Status() (string, []slog.Attr) {
	return "afpacket capture active", []slog.Attr{
		slog.String("iface", c.iface),
		slog.Int("snaplen", c.snapLen),
	}
}

// Run captures raw IP packets and emits them into the engine until ctx is
// canceled, maxPackets is reached, or a fatal socket error occurs.
func (c *Capture) Run(ctx context.Context, emit module.EmitFunc) error {
	if emit == nil {
		return fmt.Errorf("afpacket %q: emit function must not be nil", c.name)
	}

	c.src.resetDeadline()

	stopWake := context.AfterFunc(ctx, func() {
		c.src.wake()
	})
	defer stopWake()

	buf := make([]byte, c.snapLen)
	captured := 0

	for {
		if ctx.Err() != nil {
			return nil
		}

		capLen, origLen, ifIndex, err := c.src.readPacket(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				continue
			}
			return fmt.Errorf("afpacket %q read: %w", c.name, err)
		}
		if capLen <= 0 {
			continue
		}

		ifaceName := c.resolveIface(ifIndex)
		pkt, ok := netutil.DecodeRawIP(buf[:capLen], origLen, ifaceName, time.Now())
		if !ok {
			continue
		}

		if err := emit(ctx, pkt); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			c.logger.Error("afpacket emit error", "module", c.name, "err", err)
		}

		captured++
		if c.maxPackets > 0 && captured >= c.maxPackets {
			return nil
		}
	}
}

// Close closes the underlying AF_PACKET socket. Safe to call multiple times.
func (c *Capture) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.src.Close()
	})
	return err
}

func (c *Capture) resolveIface(ifIndex int) string {
	if c.iface != defaultInterface {
		return c.iface
	}
	if ifIndex <= 0 {
		return ""
	}
	now := time.Now()
	c.ifaceCacheMu.Lock()
	if entry, ok := c.ifaceCache[ifIndex]; ok && now.Before(entry.expiresAt) {
		c.ifaceCacheMu.Unlock()
		return entry.name
	}
	c.ifaceCacheMu.Unlock()

	iface, err := net.InterfaceByIndex(ifIndex)
	if err != nil {
		return ""
	}

	c.ifaceCacheMu.Lock()
	if len(c.ifaceCache) >= maxIfaceCacheEntries {
		for k, v := range c.ifaceCache {
			if !now.Before(v.expiresAt) {
				delete(c.ifaceCache, k)
			}
		}
		if len(c.ifaceCache) >= maxIfaceCacheEntries {
			clear(c.ifaceCache)
		}
	}
	c.ifaceCache[ifIndex] = ifaceCacheEntry{
		name:      iface.Name,
		expiresAt: now.Add(ifaceCacheTTL),
	}
	c.ifaceCacheMu.Unlock()
	return iface.Name
}
