// Package afpacket provides a Linux AF_PACKET (SOCK_DGRAM, Raw IP L3) Input I/O
// module for darkoob. Captured IPv4/IPv6 packets are decoded into darkoob
// Packets so existing transformers (such as modules/transform/filter) work out
// of the box, while preserving raw wire bytes and capture metadata in
// Packet.Capture for downstream sinks like modules/io/pcap.
package afpacket

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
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

// Config configures an AF_PACKET Capture input. Zero values apply safe defaults.
type Config struct {
	Name       string
	Interface  string
	SnapLen    int
	MaxPackets int
	Logger     *slog.Logger

	src packetSource
}

// Validate checks c for invalid field values without opening sockets.
func (c Config) Validate() error {
	if c.Interface != "" {
		if err := netutil.ValidateIfaceName(c.Interface); err != nil {
			return fmt.Errorf("afpacket iface: %w", err)
		}
	}
	if c.SnapLen < 0 {
		return fmt.Errorf("afpacket snaplen must be positive, got %d", c.SnapLen)
	}
	if c.MaxPackets < 0 {
		return fmt.Errorf("afpacket max_packets must be non-negative, got %d", c.MaxPackets)
	}
	return nil
}

type packetSource interface {
	readPacket(buf []byte) (capLen int, origLen uint32, ifIndex int, err error)
	ResetDeadline()
	Wake()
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
	_ engine.Input          = (*Capture)(nil)
	_ engine.StatusReporter = (*Capture)(nil)
	_ io.Closer             = (*Capture)(nil)
)

// New opens and binds a Linux AF_PACKET SOCK_DGRAM socket (or adopts an
// injected test source) and returns a ready-to-run Capture input.
func New(cfg Config) (*Capture, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "afpacket"
	}
	if cfg.Interface == "" {
		cfg.Interface = defaultInterface
	}
	if cfg.SnapLen == 0 {
		cfg.SnapLen = defaultSnapLen
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	src := cfg.src
	if src == nil {
		var err error
		src, err = openSocket(cfg.Interface)
		if err != nil {
			return nil, fmt.Errorf("afpacket %q: %w", cfg.Name, err)
		}
	}

	return &Capture{
		name:       cfg.Name,
		iface:      cfg.Interface,
		snapLen:    cfg.SnapLen,
		maxPackets: cfg.MaxPackets,
		logger:     cfg.Logger,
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
func (c *Capture) Run(ctx context.Context, emit engine.EmitFunc) error {
	return netutil.RunRawIPLoop(ctx, emit, netutil.RawIPLoopConfig{
		Label:         "afpacket",
		Name:          c.name,
		BufSize:       c.snapLen,
		MaxPackets:    c.maxPackets,
		Logger:        c.logger,
		ResetDeadline: c.src.ResetDeadline,
		Wake:          c.src.Wake,
		Read: func(buf []byte) (int, uint32, string, time.Time, error) {
			capLen, origLen, ifIndex, err := c.src.readPacket(buf)
			if err != nil || capLen <= 0 {
				return capLen, origLen, "", time.Time{}, err
			}
			now := time.Now()
			return capLen, origLen, c.resolveIfaceAt(ifIndex, now), now, nil
		},
	})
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
	return c.resolveIfaceAt(ifIndex, time.Now())
}

func (c *Capture) resolveIfaceAt(ifIndex int, now time.Time) string {
	if c.iface != defaultInterface {
		return c.iface
	}
	if ifIndex <= 0 {
		return ""
	}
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
