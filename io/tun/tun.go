// Package tun provides a Linux L3 TUN interface Input/Output I/O module for
// darkoob. Outbound IPv4/IPv6 packets routed into the TUN device by the kernel
// are decoded into darkoob Packets and emitted into a Chain, while packets
// written to ReplyOutput() / OutputPort("reply") are injected back into the
// TUN device.
package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
)

const (
	defaultInterface = "tun0"
	defaultMTU       = 1420
	minMTU           = 68
	maxMTU           = 65535
	readBufferSize   = 65535
)

// Option configures a Device.
type Option func(*config) error

type config struct {
	name    string
	iface   string
	mtu     int
	address netip.Prefix
	up      bool
	logger  *slog.Logger
	dev     tunDevice
}

// WithName sets the module name returned by Device.Name.
func WithName(name string) Option {
	return func(c *config) error {
		if name == "" {
			return fmt.Errorf("tun name must not be empty")
		}
		c.name = name
		return nil
	}
}

// WithInterface sets the kernel TUN interface name (e.g. "wg0", "tun0").
// Defaults to "tun0".
func WithInterface(iface string) Option {
	return func(c *config) error {
		if iface == "" {
			return fmt.Errorf("tun interface must not be empty")
		}
		c.iface = iface
		return nil
	}
}

// WithMTU sets the TUN interface MTU in bytes ([68, 65535]). Defaults to 1420.
func WithMTU(mtu int) Option {
	return func(c *config) error {
		if mtu < minMTU || mtu > maxMTU {
			return fmt.Errorf("tun mtu must be in [%d, %d], got %d", minMTU, maxMTU, mtu)
		}
		c.mtu = mtu
		return nil
	}
}

// WithAddress configures an IPv4 CIDR address (e.g. "10.100.0.1/24") on the
// TUN interface upon creation.
func WithAddress(cidr string) Option {
	return func(c *config) error {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return fmt.Errorf("tun address %q: %w", cidr, err)
		}
		if !p.Addr().Is4() {
			return fmt.Errorf("tun address %q: only IPv4 CIDRs are supported", cidr)
		}
		c.address = p
		return nil
	}
}

// WithUp controls whether the TUN interface is automatically brought UP
// (IFF_UP) upon creation. Defaults to false.
func WithUp(enabled bool) Option {
	return func(c *config) error {
		c.up = enabled
		return nil
	}
}

// WithLogger sets the structured logger for the TUN module.
func WithLogger(logger *slog.Logger) Option {
	return func(c *config) error {
		if logger != nil {
			c.logger = logger
		}
		return nil
	}
}

type tunDevice interface {
	readPacket(buf []byte) (int, error)
	writePacket(buf []byte) error
	resetDeadline()
	wake()
	Close() error
}

// Device is a Linux L3 TUN Input I/O module with a paired ReplyOutput() for
// injecting return IPv4/IPv6 packets back into the kernel.
type Device struct {
	name    string
	iface   string
	mtu     int
	address string
	up      bool
	logger  *slog.Logger
	dev     tunDevice

	closeOnce sync.Once
}

var (
	_ module.Input       = (*Device)(nil)
	_ module.OutputPorts = (*Device)(nil)
	_ io.Closer          = (*Device)(nil)
)

// New opens and configures a Linux TUN interface (or adopts an injected test
// device) and returns a ready-to-run Device.
func New(opts ...Option) (*Device, error) {
	cfg := config{
		name:   "tun",
		iface:  defaultInterface,
		mtu:    defaultMTU,
		logger: slog.Default(),
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("tun option must not be nil")
		}
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}

	dev := cfg.dev
	actualIface := cfg.iface
	if dev == nil {
		var err error
		dev, actualIface, err = openTUN(cfg.iface, cfg.mtu, cfg.address, cfg.up)
		if err != nil {
			return nil, fmt.Errorf("tun %q: %w", cfg.name, err)
		}
	}

	var addrStr string
	if cfg.address.IsValid() {
		addrStr = cfg.address.String()
	}

	return &Device{
		name:    cfg.name,
		iface:   actualIface,
		mtu:     cfg.mtu,
		address: addrStr,
		up:      cfg.up,
		logger:  cfg.logger,
		dev:     dev,
	}, nil
}

// Name returns the module name.
func (d *Device) Name() string {
	return d.name
}

// Interface returns the kernel TUN interface name.
func (d *Device) Interface() string {
	return d.iface
}

// MTU returns the configured MTU in bytes.
func (d *Device) MTU() int {
	return d.mtu
}

// Address returns the configured IPv4 CIDR address, or empty if unset.
func (d *Device) Address() string {
	return d.address
}

// Status returns the device's startup log message and attributes.
func (d *Device) Status() (string, []slog.Attr) {
	return "tun interface active", []slog.Attr{
		slog.String("iface", d.iface),
		slog.Int("mtu", d.mtu),
		slog.String("address", d.address),
	}
}

// Run reads raw IPv4/IPv6 packets from the TUN device and emits them into the
// engine until ctx is canceled or a fatal device error occurs.
func (d *Device) Run(ctx context.Context, emit module.EmitFunc) error {
	if emit == nil {
		return fmt.Errorf("tun %q: emit function must not be nil", d.name)
	}

	d.dev.resetDeadline()

	stopWake := context.AfterFunc(ctx, func() {
		d.dev.wake()
	})
	defer stopWake()

	buf := make([]byte, max(d.mtu+64, readBufferSize))
	for {
		if ctx.Err() != nil {
			return nil
		}

		n, err := d.dev.readPacket(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				continue
			}
			return fmt.Errorf("tun %q read: %w", d.name, err)
		}
		if n <= 0 {
			continue
		}

		pkt, ok := netutil.DecodeRawIP(buf[:n], uint32(n), d.iface, time.Now())
		if !ok {
			continue
		}

		if err := emit(ctx, pkt); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			d.logger.Error("tun emit error", "module", d.name, "iface", d.iface, "err", err)
		}
	}
}

// ReplyOutput returns a module.Output that writes raw L3 IP packets back into
// the TUN interface.
func (d *Device) ReplyOutput() module.Output {
	return &replyOutput{dev: d}
}

// OutputPort resolves a named secondary Output endpoint on the TUN device.
// Supported ports: "reply".
func (d *Device) OutputPort(name string) (module.Output, error) {
	switch name {
	case "reply":
		return d.ReplyOutput(), nil
	default:
		return nil, fmt.Errorf("tun %q: unknown output port %q (supported: reply)", d.name, name)
	}
}

// Close closes the underlying TUN device. Safe to call multiple times.
func (d *Device) Close() error {
	var err error
	d.closeOnce.Do(func() {
		err = d.dev.Close()
	})
	return err
}

type replyOutput struct {
	dev *Device
}

func (r *replyOutput) Name() string {
	return r.dev.name + "-reply"
}

func (r *replyOutput) Write(ctx context.Context, pkt *packet.Packet) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	raw, err := netutil.ExtractRawIP(pkt)
	if err != nil {
		return fmt.Errorf("tun %q reply: %w", r.dev.name, err)
	}
	if err := r.dev.dev.writePacket(raw); err != nil {
		return fmt.Errorf("tun %q write: %w", r.dev.name, err)
	}
	return nil
}
