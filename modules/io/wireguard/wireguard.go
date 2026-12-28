// Package wireguard provides a pure-Go userspace WireGuard Output I/O module
// for darkoob backed by wireguard-go and an in-memory virtual TUN device.
//
// Packets written to Tunnel.Write (containing raw L3 IPv4/IPv6 bytes, such as
// those emitted by modules/io/tun or modules/io/afpacket) are encrypted and sent
// to the matching WireGuard peer over UDP. Decrypted inbound packets from peers
// are emitted on ReplyInput() for a reverse darkoob Chain.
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

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/net/packet"
)

const (
	defaultMTU                = device.DefaultMTU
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
	_, err := writePeerUAPI(nil, p)
	return err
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
	if err := c.validateSettings(); err != nil {
		return err
	}
	return writeUAPIConfig(nil, c)
}

func (c Config) validateSettings() error {
	if c.ListenPort < 0 || c.ListenPort > 65535 {
		return fmt.Errorf("wireguard listen_port %d out of range [0, 65535]", c.ListenPort)
	}
	if err := netutil.ValidateMTU("wireguard", c.MTU); err != nil {
		return err
	}
	if c.UAPI != "" {
		if err := netutil.ValidateIfaceName(c.UAPI); err != nil {
			return fmt.Errorf("wireguard uapi interface: %w", err)
		}
	}
	if err := netutil.ValidateOptionalRange("wireguard", "outbound_buffer_size", c.OutboundBufferSize, 1, netutil.MaxQueueBufferSize); err != nil {
		return err
	}
	if err := netutil.ValidateOptionalRange("wireguard", "reply_buffer_size", c.ReplyBufferSize, 1, netutil.MaxQueueBufferSize); err != nil {
		return err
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
// for decrypted inbound L3 packets.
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
	_ engine.Output          = (*Tunnel)(nil)
	_ engine.StatusReporter  = (*Tunnel)(nil)
	_ engine.MetricsReporter = (*Tunnel)(nil)
	_ io.Closer              = (*Tunnel)(nil)
	_ netutil.ReplyReader    = (*Tunnel)(nil)
)

// New starts a userspace wireguard-go device backed by an in-memory virtual
// TUN, applies the peer configuration, and brings the tunnel up.
func New(cfg Config) (*Tunnel, error) {
	if err := cfg.validateSettings(); err != nil {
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
		return nil, err
	}

	vtun := newVirtualTUN(cfg.Name, cfg.MTU, cfg.OutboundBufferSize, cfg.ReplyBufferSize)
	wgLogger := &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf: func(format string, args ...any) {
			cfg.Logger.Error(fmt.Sprintf(format, args...), "module", cfg.Name)
		},
	}

	dev := device.NewDevice(vtun, conn.NewDefaultBind(), wgLogger)
	ok := false
	defer func() {
		if !ok {
			dev.Close()
		}
	}()

	if err := dev.IpcSet(uapiConf); err != nil {
		return nil, fmt.Errorf("wireguard %q: apply config: %w", cfg.Name, err)
	}
	if err := dev.Up(); err != nil {
		return nil, fmt.Errorf("wireguard %q: bring device up: %w", cfg.Name, err)
	}

	var uapiLn io.Closer
	if cfg.UAPI != "" {
		uapiLn, err = openUAPIListener(cfg.UAPI, dev)
		if err != nil {
			return nil, fmt.Errorf("wireguard %q: %w", cfg.Name, err)
		}
	}

	boundPort := cfg.ListenPort
	if boundPort == 0 {
		if status, err := dev.IpcGet(); err == nil {
			if p, ok := parseListenPort(status); ok {
				boundPort = p
			}
		}
	}

	ok = true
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

// ListenPort returns the active local UDP port bound by WireGuard.
func (t *Tunnel) ListenPort() int { return t.listenPort }

// DroppedReplies returns the number of decrypted inbound packets dropped
// because the reply buffer was full (or no reply consumer was bound).
func (t *Tunnel) DroppedReplies() uint64 { return t.vtun.droppedReplies.Load() }

// Metrics implements engine.MetricsReporter, exposing dropped reply counts.
func (t *Tunnel) Metrics() []engine.Metric {
	return []engine.Metric{
		{
			Name:   "darkoob_wireguard_dropped_replies_total",
			Help:   "Total decrypted WireGuard inbound packets dropped due to a full reply buffer.",
			Type:   "counter",
			Labels: map[string]string{"wireguard": t.name},
			Value:  float64(t.DroppedReplies()),
		},
	}
}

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
	raw, owned, err := netutil.ExtractRawIPWithOwnership(pkt)
	if err != nil {
		return fmt.Errorf("wireguard %q: %w", t.name, err)
	}
	if len(raw) > t.mtu {
		return fmt.Errorf("wireguard %q: packet size %d exceeds MTU %d", t.name, len(raw), t.mtu)
	}

	var ctxDone <-chan struct{}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		ctxDone = ctx.Done()
	}

	select {
	case <-t.vtun.closed:
		return net.ErrClosed
	default:
	}

	msg := outboundMsg{data: raw}
	if !owned {
		bp := t.vtun.getOutBuf(len(raw))
		buf := (*bp)[:len(raw)]
		copy(buf, raw)
		msg = outboundMsg{data: buf, poolBuf: bp}
	}
	select {
	case <-t.vtun.closed:
		t.vtun.putOutBuf(msg.poolBuf)
		return net.ErrClosed
	case <-ctxDone:
		t.vtun.putOutBuf(msg.poolBuf)
		return ctx.Err()
	case t.vtun.outbound <- msg:
		return nil
	}
}

// ReplyInput returns a engine.Input that emits decrypted inbound L3 packets
// received from WireGuard peers.
func (t *Tunnel) ReplyInput() engine.Input {
	return netutil.ReplyInput[*Tunnel]{Parent: t}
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

// RunReplies emits decrypted inbound L3 packets received from WireGuard peers
// until ctx is canceled or the tunnel closes.
func (t *Tunnel) RunReplies(ctx context.Context, emit engine.EmitFunc) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.vtun.closed:
			return nil
		case batch := <-t.vtun.inbound:
			t.vtun.inboundQueued.Add(-int64(len(batch.packets)))
			for _, raw := range batch.packets {
				if ctx.Err() != nil {
					return nil
				}
				pkt, ok := netutil.DecodeRawIPOwned(raw, uint32(len(raw)), t.name, batch.ts)
				if !ok {
					continue
				}
				if err := emit(ctx, pkt); err != nil && ctx.Err() == nil {
					t.logger.Error("wireguard reply emit error", "module", t.name, "err", err)
				}
			}
		}
	}
}

// GenerateKeyPair generates a base64-encoded Curve25519 private/public key
// pair compatible with WireGuard.
func GenerateKeyPair() (privateKey, publicKey string, err error) {
	var priv [32]byte
	defer clear(priv[:])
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

func emitUAPI(b *strings.Builder, format string, args ...any) {
	if b != nil {
		fmt.Fprintf(b, format, args...)
	}
}

func buildUAPIConfig(cfg Config) (string, error) {
	var b strings.Builder
	if err := writeUAPIConfig(&b, cfg); err != nil {
		return "", err
	}
	return b.String(), nil
}

func writeUAPIConfig(b *strings.Builder, cfg Config) error {
	name := cfg.Name
	if name == "" {
		name = "wireguard"
	}
	if strings.TrimSpace(cfg.PrivateKey) == "" {
		return fmt.Errorf("wireguard %q: missing required private_key", name)
	}
	privHex, err := keyToHex(cfg.PrivateKey, false)
	if err != nil {
		return fmt.Errorf("wireguard %q: private_key: %w", name, err)
	}

	emitUAPI(b, "private_key=%s\n", privHex)
	if cfg.ListenPort > 0 {
		emitUAPI(b, "listen_port=%d\n", cfg.ListenPort)
	}
	emitUAPI(b, "replace_peers=true\n")

	var seenPeers map[string]struct{}
	if len(cfg.Peers) > 1 {
		seenPeers = make(map[string]struct{}, len(cfg.Peers))
	}
	for i, peer := range cfg.Peers {
		pubHex, err := writePeerUAPI(b, peer)
		if err != nil {
			return fmt.Errorf("wireguard %q: peers[%d] %w", name, i, err)
		}
		if seenPeers != nil {
			if _, dup := seenPeers[pubHex]; dup {
				return fmt.Errorf("wireguard %q: peers[%d] duplicate public_key", name, i)
			}
			seenPeers[pubHex] = struct{}{}
		}
	}
	return nil
}

func writePeerUAPI(b *strings.Builder, peer PeerConfig) (string, error) {
	pubHex, err := keyToHex(peer.PublicKey, false)
	if err != nil {
		return "", fmt.Errorf("public_key: %w", err)
	}
	emitUAPI(b, "public_key=%s\n", pubHex)
	if peer.PresharedKey != "" {
		pskHex, err := keyToHex(peer.PresharedKey, true)
		if err != nil {
			return "", fmt.Errorf("preshared_key: %w", err)
		}
		emitUAPI(b, "preshared_key=%s\n", pskHex)
	}
	if peer.Endpoint != "" {
		ap, err := validateEndpoint(peer.Endpoint)
		if err != nil {
			return "", fmt.Errorf("endpoint: %w", err)
		}
		emitUAPI(b, "endpoint=%s\n", ap.String())
	}
	if len(peer.AllowedIPs) > 0 {
		emitUAPI(b, "replace_allowed_ips=true\n")
		for j, cidr := range peer.AllowedIPs {
			prefix, err := netip.ParsePrefix(cidr)
			if err != nil {
				return "", fmt.Errorf("allowed_ips[%d] %q: %w", j, cidr, err)
			}
			emitUAPI(b, "allowed_ip=%s\n", prefix.String())
		}
	}
	if peer.PersistentKeepalive < 0 || peer.PersistentKeepalive > 65535 {
		return "", fmt.Errorf("persistent_keepalive %d out of range [0, 65535]", peer.PersistentKeepalive)
	}
	if peer.PersistentKeepalive > 0 {
		emitUAPI(b, "persistent_keepalive_interval=%d\n", peer.PersistentKeepalive)
	}
	return pubHex, nil
}

func validateEndpoint(endpoint string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("invalid ip:port %q: %w", endpoint, err)
	}
	if ap.Addr().Zone() != "" {
		return netip.AddrPort{}, fmt.Errorf("endpoint %q must not include an IPv6 zone", endpoint)
	}
	if ap.Addr().IsUnspecified() {
		return netip.AddrPort{}, fmt.Errorf("endpoint %q must not use an unspecified IP address", endpoint)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("endpoint %q must specify a non-zero port", endpoint)
	}
	return ap, nil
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
	var zeroKey [32]byte
	if !allowZero && bytes.Equal(raw, zeroKey[:]) {
		return "", fmt.Errorf("WireGuard key must not be all zeros")
	}
	return hex.EncodeToString(raw), nil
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
