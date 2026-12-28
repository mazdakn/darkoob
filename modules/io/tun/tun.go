// Package tun provides a Linux L3 TUN interface Input/Output I/O module for
// darkoob. Outbound IPv4/IPv6 packets routed into the TUN device by the kernel
// are decoded into darkoob Packets and emitted into a Chain, while packets
// written to ReplyOutput() are injected back into the TUN device.
package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/net/packet"
)

const (
	defaultInterface = "tun0"
	defaultMTU       = 1420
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
	_, err := c.validateAndParseAddress()
	return err
}

func (c Config) validateAndParseAddress() (netip.Prefix, error) {
	if c.Interface != "" {
		if err := netutil.ValidateIfaceName(c.Interface); err != nil {
			return netip.Prefix{}, fmt.Errorf("tun iface: %w", err)
		}
	}
	if err := netutil.ValidateMTU("tun", c.MTU); err != nil {
		return netip.Prefix{}, err
	}
	return parseAddress(c.Address)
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
	ResetDeadline()
	Wake()
	Close() error
}

type tunWriteTarget struct {
	dev tunDevice
	wd  interface{ SetWriteDeadline(time.Time) error }
}

func (t tunWriteTarget) Write(p []byte) (int, error) {
	if err := t.dev.writePacket(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (t tunWriteTarget) SetWriteDeadline(dl time.Time) error {
	return t.wd.SetWriteDeadline(dl)
}

// Device is a Linux L3 TUN Input I/O module with a paired ReplyOutput() for
// injecting return IPv4/IPv6 packets back into the kernel.
type Device struct {
	name    string
	iface   string
	mtu     int
	address string
	logger  *slog.Logger
	dev     tunDevice
	writer  netutil.DeadlineWriter

	closeOnce sync.Once
}

var (
	_ engine.Input          = (*Device)(nil)
	_ engine.StatusReporter = (*Device)(nil)
	_ io.Closer             = (*Device)(nil)
	_ netutil.ReplyWriter   = (*Device)(nil)
)

// New opens and configures a Linux TUN interface (or adopts an injected test
// device) and returns a ready-to-run Device.
func New(cfg Config) (*Device, error) {
	addr, err := cfg.validateAndParseAddress()
	if err != nil {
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
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	dev := cfg.dev
	actualIface := cfg.Interface
	if dev == nil {
		dev, actualIface, err = openTUN(cfg.Interface, cfg.MTU, addr, cfg.Up)
		if err != nil {
			return nil, fmt.Errorf("tun %q: %w", cfg.Name, err)
		}
	}

	var addrStr string
	if addr.IsValid() {
		addrStr = addr.String()
	}

	d := &Device{
		name:    cfg.Name,
		iface:   actualIface,
		mtu:     cfg.MTU,
		address: addrStr,
		logger:  cfg.Logger,
		dev:     dev,
	}
	if wd, ok := dev.(interface{ SetWriteDeadline(time.Time) error }); ok {
		d.writer.Init(tunWriteTarget{dev: dev, wd: wd})
	}
	return d, nil
}

// Name returns the module name.
func (d *Device) Name() string {
	return d.name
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
		ResetDeadline: d.dev.ResetDeadline,
		Wake:          d.dev.Wake,
		Read: func(buf []byte) (int, uint32, string, time.Time, error) {
			n, err := d.dev.readPacket(buf)
			return n, uint32(max(n, 0)), d.iface, time.Time{}, err
		},
	})
}

// ReplyOutput returns a engine.Output that writes raw L3 IP packets back into
// the TUN interface.
func (d *Device) ReplyOutput() engine.Output {
	return netutil.ReplyOutput[*Device]{Parent: d}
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
	if d.writer.Ready() {
		if err := d.writer.Write(ctx, raw, 0); err != nil {
			if ctx != nil && ctx.Err() != nil && errors.Is(err, ctx.Err()) {
				return err
			}
			return fmt.Errorf("tun %q write: %w", d.name, err)
		}
		return nil
	}
	if err := d.dev.writePacket(raw); err != nil {
		return fmt.Errorf("tun %q write: %w", d.name, err)
	}
	return nil
}
