// Package wireguard provides a pure-Go userspace WireGuard Output I/O module
// for darkoob backed by wireguard-go and an in-memory virtual TUN device.
//
// Packets written to Tunnel.Write (containing raw L3 IPv4/IPv6 bytes, such as
// those emitted by io/tun or io/afpacket) are encrypted and sent to the
// matching WireGuard peer over UDP. Decrypted inbound packets from peers are
// emitted on ReplyInput() / InputPort("reply") for a reverse darkoob Chain.
package wireguard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
)

const (
	defaultMTU                = device.DefaultMTU
	minMTU                    = 68
	maxMTU                    = 65535
	defaultOutboundBufferSize = 256
	defaultReplyBufferSize    = 256
)

// PeerConfig describes a remote WireGuard peer.
type PeerConfig struct {
	PublicKey           string
	PresharedKey        string
	Endpoint            string
	AllowedIPs          []string
	PersistentKeepalive int
}

// Validate checks p for invalid keys, endpoint, CIDRs, or keepalive interval.
func (p PeerConfig) Validate() error {
	if _, err := keyToHex(p.PublicKey, false); err != nil {
		return fmt.Errorf("public_key: %w", err)
	}
	if p.PresharedKey != "" {
		if _, err := keyToHex(p.PresharedKey, true); err != nil {
			return fmt.Errorf("preshared_key: %w", err)
		}
	}
	if p.Endpoint != "" {
		if _, err := validateEndpoint(p.Endpoint); err != nil {
			return fmt.Errorf("endpoint: %w", err)
		}
	}
	for j, cidr := range p.AllowedIPs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("allowed_ips[%d] %q: %w", j, cidr, err)
		}
	}
	if p.PersistentKeepalive < 0 || p.PersistentKeepalive > 65535 {
		return fmt.Errorf("persistent_keepalive %d out of range [0, 65535]", p.PersistentKeepalive)
	}
	return nil
}

// LogValue redacts PresharedKey when PeerConfig is logged via slog.
func (p PeerConfig) LogValue() slog.Value {
	psk := ""
	if p.PresharedKey != "" {
		psk = "[REDACTED]"
	}
	return slog.GroupValue(
		slog.String("public_key", p.PublicKey),
		slog.String("preshared_key", psk),
		slog.String("endpoint", p.Endpoint),
		slog.Any("allowed_ips", p.AllowedIPs),
		slog.Int("persistent_keepalive", p.PersistentKeepalive),
	)
}

// Config configures a userspace WireGuard Tunnel. Zero values apply safe defaults.
type Config struct {
	Name               string
	PrivateKey         string
	ListenPort         int
	MTU                int
	Peers              []PeerConfig
	UAPI               string
	OutboundBufferSize int
	ReplyBufferSize    int
	Logger             *slog.Logger
}

// Validate checks c and all configured peers without opening sockets or UAPI
// listeners.
func (c Config) Validate() error {
	name := c.Name
	if name == "" {
		name = "wireguard"
	}
	if strings.TrimSpace(c.PrivateKey) == "" {
		return fmt.Errorf("wireguard %q: missing required private_key", name)
	}
	if _, err := keyToHex(c.PrivateKey, false); err != nil {
		return fmt.Errorf("wireguard %q: private_key: %w", name, err)
	}
	if c.ListenPort < 0 || c.ListenPort > 65535 {
		return fmt.Errorf("wireguard listen_port %d out of range [0, 65535]", c.ListenPort)
	}
	if c.MTU != 0 && (c.MTU < minMTU || c.MTU > maxMTU) {
		return fmt.Errorf("wireguard mtu must be in [%d, %d], got %d", minMTU, maxMTU, c.MTU)
	}
	if c.UAPI != "" {
		if err := validateUAPIInterface(c.UAPI); err != nil {
			return fmt.Errorf("wireguard uapi interface: %w", err)
		}
	}
	if c.OutboundBufferSize < 0 {
		return fmt.Errorf("wireguard outbound_buffer_size must be positive, got %d", c.OutboundBufferSize)
	}
	if c.ReplyBufferSize < 0 {
		return fmt.Errorf("wireguard reply_buffer_size must be positive, got %d", c.ReplyBufferSize)
	}
	for i, peer := range c.Peers {
		if err := peer.Validate(); err != nil {
			return fmt.Errorf("wireguard %q: peers[%d] %w", name, i, err)
		}
	}
	return nil
}

// LogValue redacts PrivateKey when Config is logged via slog.
func (c Config) LogValue() slog.Value {
	priv := ""
	if c.PrivateKey != "" {
		priv = "[REDACTED]"
	}
	return slog.GroupValue(
		slog.String("name", c.Name),
		slog.String("private_key", priv),
		slog.Int("listen_port", c.ListenPort),
		slog.Int("mtu", c.MTU),
		slog.Int("peers", len(c.Peers)),
		slog.String("uapi", c.UAPI),
		slog.Int("outbound_buffer_size", c.OutboundBufferSize),
		slog.Int("reply_buffer_size", c.ReplyBufferSize),
	)
}

// Tunnel is a userspace WireGuard Output I/O module with a paired ReplyInput()
// / InputPort("reply") for decrypted inbound L3 packets.
type Tunnel struct {
	name       string
	mtu        int
	listenPort int
	uapiIface  string
	logger     *slog.Logger

	vtun   *virtualTUN
	dev    *device.Device
	uapiLn io.Closer

	closeOnce sync.Once
}

var (
	_ module.Output         = (*Tunnel)(nil)
	_ module.InputPorts     = (*Tunnel)(nil)
	_ module.StatusReporter = (*Tunnel)(nil)
	_ io.Closer             = (*Tunnel)(nil)
	_ module.Input          = replyInput{}
	_ io.Closer             = replyInput{}
)

// New starts a userspace wireguard-go device backed by an in-memory virtual
// TUN, applies the peer configuration, and brings the tunnel up.
func New(cfg Config) (*Tunnel, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "wireguard"
	}
	if cfg.MTU == 0 {
		cfg.MTU = defaultMTU
	}
	if cfg.OutboundBufferSize == 0 {
		cfg.OutboundBufferSize = defaultOutboundBufferSize
	}
	if cfg.ReplyBufferSize == 0 {
		cfg.ReplyBufferSize = defaultReplyBufferSize
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	uapiConf, err := buildUAPIConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("wireguard %q: %w", cfg.Name, err)
	}

	vtun := newVirtualTUN(cfg.Name, cfg.MTU, cfg.OutboundBufferSize, cfg.ReplyBufferSize)
	wgLogger := &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf: func(format string, args ...any) {
			cfg.Logger.Error(fmt.Sprintf(format, args...), "module", cfg.Name)
		},
	}

	dev := device.NewDevice(vtun, conn.NewDefaultBind(), wgLogger)
	if err := dev.IpcSet(uapiConf); err != nil {
		dev.Close()
		return nil, fmt.Errorf("wireguard %q: apply config: %w", cfg.Name, err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("wireguard %q: bring device up: %w", cfg.Name, err)
	}

	var uapiLn io.Closer
	if cfg.UAPI != "" {
		uapiLn, err = openUAPIListener(cfg.UAPI, dev)
		if err != nil {
			dev.Close()
			return nil, fmt.Errorf("wireguard %q: %w", cfg.Name, err)
		}
	}

	boundPort := cfg.ListenPort
	if status, err := dev.IpcGet(); err == nil {
		if p, ok := parseListenPort(status); ok {
			boundPort = p
		}
	}

	return &Tunnel{
		name:       cfg.Name,
		mtu:        cfg.MTU,
		listenPort: boundPort,
		uapiIface:  cfg.UAPI,
		logger:     cfg.Logger,
		vtun:       vtun,
		dev:        dev,
		uapiLn:     uapiLn,
	}, nil
}

// Name returns the module name.
func (t *Tunnel) Name() string { return t.name }

// MTU returns the configured virtual TUN MTU in bytes.
func (t *Tunnel) MTU() int { return t.mtu }

// ListenPort returns the active local UDP port bound by WireGuard.
func (t *Tunnel) ListenPort() int { return t.listenPort }

// UAPI returns the UAPI interface name, if enabled.
func (t *Tunnel) UAPI() string { return t.uapiIface }

// DroppedReplies returns the number of decrypted inbound packets dropped
// because the reply buffer was full (or no reply consumer was bound).
func (t *Tunnel) DroppedReplies() uint64 { return t.vtun.droppedReplies.Load() }

// Status returns the tunnel's startup log message and attributes.
func (t *Tunnel) Status() (string, []slog.Attr) {
	return "wireguard tunnel active", []slog.Attr{
		slog.Int("listen_port", t.listenPort),
		slog.Int("mtu", t.mtu),
		slog.String("uapi", t.uapiIface),
	}
}

// Write enqueues a raw L3 IPv4/IPv6 packet for WireGuard encryption and
// transmission to the matching peer.
func (t *Tunnel) Write(ctx context.Context, pkt *packet.Packet) error {
	raw, err := netutil.ExtractRawIP(pkt)
	if err != nil {
		return fmt.Errorf("wireguard %q: %w", t.name, err)
	}
	if len(raw) > t.mtu {
		return fmt.Errorf("wireguard %q: packet size %d exceeds MTU %d", t.name, len(raw), t.mtu)
	}

	select {
	case <-t.vtun.closed:
		return net.ErrClosed
	default:
	}

	cp := bytes.Clone(raw)
	select {
	case <-t.vtun.closed:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	case t.vtun.outbound <- cp:
		return nil
	}
}

// ReplyInput returns a module.Input that emits decrypted inbound L3 packets
// received from WireGuard peers.
func (t *Tunnel) ReplyInput() module.Input {
	return replyInput{tunnel: t}
}

// InputPort resolves a named secondary Input endpoint on the Tunnel.
// Supported ports: "reply".
func (t *Tunnel) InputPort(name string) (module.Input, error) {
	switch name {
	case "reply":
		return t.ReplyInput(), nil
	default:
		return nil, fmt.Errorf("wireguard %q: unknown input port %q (supported: reply)", t.name, name)
	}
}

// Close shuts down the UAPI listener (if enabled), WireGuard device, and
// virtual TUN. Safe to call multiple times.
func (t *Tunnel) Close() error {
	var closeErr error
	t.closeOnce.Do(func() {
		if t.uapiLn != nil {
			if err := t.uapiLn.Close(); err != nil {
				closeErr = err
			}
		}
		t.dev.Close()
		if dropped := t.DroppedReplies(); dropped > 0 {
			t.logger.Warn("wireguard replies dropped", "module", t.name, "dropped_replies", dropped)
		}
	})
	return closeErr
}

type replyInput struct {
	tunnel *Tunnel
}

func (r replyInput) Name() string {
	return r.tunnel.name + "-replies"
}

func (r replyInput) Close() error {
	return r.tunnel.Close()
}

func (r replyInput) Run(ctx context.Context, emit module.EmitFunc) error {
	if emit == nil {
		return fmt.Errorf("wireguard %q: emit function must not be nil", r.tunnel.name)
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-r.tunnel.vtun.closed:
			return nil
		case raw := <-r.tunnel.vtun.inbound:
			pkt, ok := netutil.DecodeRawIP(raw, uint32(len(raw)), r.tunnel.name, time.Now())
			if !ok {
				continue
			}
			if err := emit(ctx, pkt); err != nil && ctx.Err() == nil {
				r.tunnel.logger.Error("wireguard reply emit error", "module", r.tunnel.name, "err", err)
			}
		}
	}
}

// GenerateKeyPair generates a base64-encoded Curve25519 private/public key
// pair compatible with WireGuard.
func GenerateKeyPair() (privateKey, publicKey string, err error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", fmt.Errorf("read random bytes: %w", err)
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	key, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return "", "", fmt.Errorf("derive x25519 key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(priv[:]),
		base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
		nil
}

func buildUAPIConfig(cfg Config) (string, error) {
	privHex, err := keyToHex(cfg.PrivateKey, false)
	if err != nil {
		return "", fmt.Errorf("private_key: %w", err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)
	if cfg.ListenPort > 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", cfg.ListenPort)
	}
	fmt.Fprintf(&b, "replace_peers=true\n")

	for i, peer := range cfg.Peers {
		pubHex, err := keyToHex(peer.PublicKey, false)
		if err != nil {
			return "", fmt.Errorf("peers[%d] public_key: %w", i, err)
		}
		fmt.Fprintf(&b, "public_key=%s\n", pubHex)
		if peer.PresharedKey != "" {
			pskHex, err := keyToHex(peer.PresharedKey, true)
			if err != nil {
				return "", fmt.Errorf("peers[%d] preshared_key: %w", i, err)
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", pskHex)
		}
		if peer.Endpoint != "" {
			ap, err := validateEndpoint(peer.Endpoint)
			if err != nil {
				return "", fmt.Errorf("peers[%d] endpoint: %w", i, err)
			}
			fmt.Fprintf(&b, "endpoint=%s\n", ap.String())
		}
		if len(peer.AllowedIPs) > 0 {
			fmt.Fprintf(&b, "replace_allowed_ips=true\n")
			for j, cidr := range peer.AllowedIPs {
				prefix, err := netip.ParsePrefix(cidr)
				if err != nil {
					return "", fmt.Errorf("peers[%d] allowed_ips[%d] %q: %w", i, j, cidr, err)
				}
				fmt.Fprintf(&b, "allowed_ip=%s\n", prefix.String())
			}
		}
		if peer.PersistentKeepalive < 0 || peer.PersistentKeepalive > 65535 {
			return "", fmt.Errorf("peers[%d] persistent_keepalive %d out of range [0, 65535]", i, peer.PersistentKeepalive)
		}
		if peer.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", peer.PersistentKeepalive)
		}
	}
	return b.String(), nil
}

func validateEndpoint(endpoint string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("invalid ip:port %q: %w", endpoint, err)
	}
	if ap.Addr().Zone() != "" {
		return netip.AddrPort{}, fmt.Errorf("endpoint %q must not include an IPv6 zone", endpoint)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("endpoint %q must specify a non-zero port", endpoint)
	}
	return ap, nil
}

// maxUAPIIfaceLen matches Linux IFNAMSIZ (16) minus the NUL terminator.
const maxUAPIIfaceLen = 15

func validateUAPIInterface(iface string) error {
	if iface == "" {
		return fmt.Errorf("interface name must not be empty")
	}
	if len(iface) > maxUAPIIfaceLen {
		return fmt.Errorf("interface name %q exceeds %d bytes", iface, maxUAPIIfaceLen)
	}
	if iface == "." || iface == ".." {
		return fmt.Errorf("invalid interface name %q", iface)
	}
	if strings.ContainsAny(iface, "/\\") {
		return fmt.Errorf("interface name %q must not contain path separators", iface)
	}
	if strings.IndexFunc(iface, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return fmt.Errorf("interface name %q must not contain whitespace or control characters", iface)
	}
	return nil
}

func keyToHex(k string, allowZero bool) (string, error) {
	k = strings.TrimSpace(k)
	var raw []byte
	if len(k) == 64 {
		if decoded, err := hex.DecodeString(k); err == nil {
			raw = decoded
		}
	}
	if raw == nil {
		decoded, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(decoded) != 32 {
			return "", fmt.Errorf("invalid 32-byte WireGuard key")
		}
		raw = decoded
	}
	if !allowZero && isAllZero(raw) {
		return "", fmt.Errorf("WireGuard key must not be all zeros")
	}
	return hex.EncodeToString(raw), nil
}

func isAllZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func parseListenPort(status string) (int, bool) {
	sc := bufio.NewScanner(strings.NewReader(status))
	for sc.Scan() {
		if val, ok := strings.CutPrefix(sc.Text(), "listen_port="); ok {
			p, err := strconv.Atoi(strings.TrimSpace(val))
			if err == nil && p > 0 {
				return p, true
			}
		}
	}
	return 0, false
}
