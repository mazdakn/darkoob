// Package tun provides a Linux L3 TUN interface Input/Output I/O module for
// darkoob. Outbound IPv4/IPv6 packets routed into the TUN device by the kernel
// are decoded into darkoob Packets and emitted into a Chain, while packets
// written to ReplyOutput() / OutputPort("reply") are injected back into the
// TUN device.
package tun

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"sync"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/net/packet"
)

const (
	defaultInterface = "tun0"
	defaultMTU       = 1420
	minMTU           = 68
	maxMTU           = 65535
	readBufferSize   = 65535
)

// Config configures a Linux TUN Device. Zero values apply safe defaults.
type Config struct {
	Name      string
	Interface string
	MTU       int
	Address   string
	Up        bool
	Logger    *slog.Logger

	dev tunDevice
}

// Validate checks c for invalid field values without opening a TUN device.
func (c Config) Validate() error {
	if c.Interface != "" {
		if err := netutil.ValidateIfaceName(c.Interface); err != nil {
			return fmt.Errorf("tun iface: %w", err)
		}
	}
	if c.MTU != 0 && (c.MTU < minMTU || c.MTU > maxMTU) {
		return fmt.Errorf("tun mtu must be in [%d, %d], got %d", minMTU, maxMTU, c.MTU)
	}
	if _, err := parseAddress(c.Address); err != nil {
		return err
	}
	return nil
}

func parseAddress(raw string) (netip.Prefix, error) {
	if raw == "" {
		return netip.Prefix{}, nil
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("tun address %q: %w", raw, err)
	}
	if !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("tun address %q: only IPv4 CIDRs are supported", raw)
	}
	return p, nil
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
	_ engine.Input          = (*Device)(nil)
	_ engine.OutputPorts    = (*Device)(nil)
	_ engine.StatusReporter = (*Device)(nil)
	_ io.Closer             = (*Device)(nil)
	_ netutil.ReplyWriter   = (*Device)(nil)
)

// New opens and configures a Linux TUN interface (or adopts an injected test
// device) and returns a ready-to-run Device.
func New(cfg Config) (*Device, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "tun"
	}
	if cfg.Interface == "" {
		cfg.Interface = defaultInterface
	}
	if cfg.MTU == 0 {
		cfg.MTU = defaultMTU
	}
	addr, err := parseAddress(cfg.Address)
	if err != nil {
		return nil, err
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	dev := cfg.dev
	actualIface := cfg.Interface
	if dev == nil {
		var err error
		dev, actualIface, err = openTUN(cfg.Interface, cfg.MTU, addr, cfg.Up)
		if err != nil {
			return nil, fmt.Errorf("tun %q: %w", cfg.Name, err)
		}
	}

	var addrStr string
	if addr.IsValid() {
		addrStr = addr.String()
	}

	return &Device{
		name:    cfg.Name,
		iface:   actualIface,
		mtu:     cfg.MTU,
		address: addrStr,
		up:      cfg.Up,
		logger:  cfg.Logger,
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
func (d *Device) Run(ctx context.Context, emit engine.EmitFunc) error {
	return netutil.RunRawIPLoop(ctx, emit, netutil.RawIPLoopConfig{
		Label:         "tun",
		Name:          d.name,
		BufSize:       max(d.mtu+64, readBufferSize),
		Logger:        d.logger,
		ResetDeadline: d.dev.resetDeadline,
		Wake:          d.dev.wake,
		Read: func(buf []byte) (int, uint32, string, error) {
			n, err := d.dev.readPacket(buf)
			return n, uint32(max(n, 0)), d.iface, err
		},
	})
}

// ReplyOutput returns a engine.Output that writes raw L3 IP packets back into
// the TUN interface.
func (d *Device) ReplyOutput() engine.Output {
	return netutil.ReplyOutput[*Device]{Parent: d}
}

// OutputPort resolves a named secondary Output endpoint on the TUN device.
// Supported ports: "reply".
func (d *Device) OutputPort(name string) (engine.Output, error) {
	return netutil.ReplyOutputPort("tun", d, name)
}

// Close closes the underlying TUN device. Safe to call multiple times.
func (d *Device) Close() error {
	var err error
	d.closeOnce.Do(func() {
		err = d.dev.Close()
	})
	return err
}

// WriteReply writes a raw L3 IP packet back into the TUN device.
func (d *Device) WriteReply(ctx context.Context, pkt *packet.Packet) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	raw, err := netutil.ExtractRawIP(pkt)
	if err != nil {
		return fmt.Errorf("tun %q reply: %w", d.name, err)
	}
	if err := d.dev.writePacket(raw); err != nil {
		return fmt.Errorf("tun %q write: %w", d.name, err)
	}
	return nil
}
