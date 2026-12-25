// Package pktgen provides a synthetic random TCP/UDP packet generator
// implementing engine.Input for darkoob pipelines, load testing, and unit
// tests of other modules.
//
// In addition to running as an Engine Input source via Run, callers in unit
// tests can pull packets directly with Next and Generate using a fixed Seed
// for deterministic, reproducible packet streams.
package pktgen

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log/slog"
	mathrand "math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

const (
	defaultName       = "pktgen"
	defaultSrcCIDR    = "10.0.0.0/8"
	defaultDstCIDR    = "198.51.100.0/24"
	defaultSrcPortMin = 1024
	defaultPortMin    = 1
	defaultPortMax    = 65535
	defaultMinPayload = 16
	defaultMaxPayload = 256
	maxPayloadLimit   = 65535
)

// Config configures a random TCP/UDP packet Generator. Zero values apply safe
// defaults (both TCP and UDP, 10.0.0.0/8 -> 198.51.100.0/24, 16-256 byte
// payloads, unlimited packets, unthrottled).
type Config struct {
	Name         string
	Protos       []proto.Proto // Defaults to [proto.TCP, proto.UDP]; only TCP and UDP are supported.
	SrcCIDR      string        // IPv4 or IPv6 CIDR for generated Src IPs (default "10.0.0.0/8").
	DstCIDR      string        // IPv4 or IPv6 CIDR for generated Dst IPs (default "198.51.100.0/24").
	SrcPortMin   uint16        // Inclusive lower bound for Src ports (default 1024, or 1 if SrcPortMax > 0).
	SrcPortMax   uint16        // Inclusive upper bound for Src ports (default 65535).
	DstPortMin   uint16        // Inclusive lower bound for Dst ports (default 1).
	DstPortMax   uint16        // Inclusive upper bound for Dst ports (default 65535).
	MinPayload   int           // Minimum payload length in bytes (default 16 when MaxPayload == 0).
	MaxPayload   int           // Maximum payload length in bytes (default 256 when MinPayload == 0, else MinPayload).
	IngressIface string        // Optional IngressIface tag set on every generated packet.
	MaxPackets   int           // Maximum packets emitted by Run (0 = unlimited until ctx cancellation).
	Interval     time.Duration // Optional delay between emitted packets in Run (0 = unthrottled).
	Seed         int64         // Optional deterministic PRNG seed (used when HasSeed is true).
	HasSeed      bool
	Logger       *slog.Logger
}

// Validate checks c for invalid CIDRs, protocols, port/payload bounds, or
// negative counts/durations.
func (c Config) Validate() error {
	for _, p := range c.Protos {
		if p != proto.TCP && p != proto.UDP {
			return fmt.Errorf("pktgen unsupported protocol %q (supported: tcp, udp)", p)
		}
	}
	if c.SrcCIDR != "" {
		if _, err := netip.ParsePrefix(c.SrcCIDR); err != nil {
			return fmt.Errorf("pktgen invalid src_cidr %q: %w", c.SrcCIDR, err)
		}
	}
	if c.DstCIDR != "" {
		if _, err := netip.ParsePrefix(c.DstCIDR); err != nil {
			return fmt.Errorf("pktgen invalid dst_cidr %q: %w", c.DstCIDR, err)
		}
	}
	if c.SrcPortMin > 0 && c.SrcPortMax > 0 && c.SrcPortMin > c.SrcPortMax {
		return fmt.Errorf("pktgen src_port_min (%d) must be <= src_port_max (%d)", c.SrcPortMin, c.SrcPortMax)
	}
	if c.DstPortMin > 0 && c.DstPortMax > 0 && c.DstPortMin > c.DstPortMax {
		return fmt.Errorf("pktgen dst_port_min (%d) must be <= dst_port_max (%d)", c.DstPortMin, c.DstPortMax)
	}
	if c.MinPayload < 0 {
		return fmt.Errorf("pktgen min_payload must be non-negative, got %d", c.MinPayload)
	}
	if c.MaxPayload < 0 {
		return fmt.Errorf("pktgen max_payload must be non-negative, got %d", c.MaxPayload)
	}
	if c.MaxPayload > 0 && c.MinPayload > c.MaxPayload {
		return fmt.Errorf("pktgen min_payload (%d) must be <= max_payload (%d)", c.MinPayload, c.MaxPayload)
	}
	if c.MinPayload > maxPayloadLimit {
		return fmt.Errorf("pktgen min_payload (%d) exceeds maximum (%d)", c.MinPayload, maxPayloadLimit)
	}
	if c.MaxPayload > maxPayloadLimit {
		return fmt.Errorf("pktgen max_payload (%d) exceeds maximum (%d)", c.MaxPayload, maxPayloadLimit)
	}
	if c.MaxPackets < 0 {
		return fmt.Errorf("pktgen max_packets must be non-negative, got %d", c.MaxPackets)
	}
	if c.Interval < 0 {
		return fmt.Errorf("pktgen interval must be non-negative, got %v", c.Interval)
	}
	return nil
}

// Generator is a concurrent-safe random TCP/UDP packet source implementing
// engine.Input and engine.StatusReporter.
type Generator struct {
	name         string
	protos       []proto.Proto
	srcPrefix    netip.Prefix
	dstPrefix    netip.Prefix
	srcPortMin   uint16
	srcPortMax   uint16
	dstPortMin   uint16
	dstPortMax   uint16
	minPayload   int
	maxPayload   int
	ingressIface string
	maxPackets   int
	interval     time.Duration
	logger       *slog.Logger

	mu        sync.Mutex
	rng       *mathrand.Rand
	generated atomic.Uint64
}

var (
	_ engine.Input          = (*Generator)(nil)
	_ engine.StatusReporter = (*Generator)(nil)
)

// New constructs a random TCP/UDP packet Generator from cfg.
func New(cfg Config) (*Generator, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	name := cfg.Name
	if name == "" {
		name = defaultName
	}

	protos := slices.Clone(cfg.Protos)
	if len(protos) == 0 {
		protos = []proto.Proto{proto.TCP, proto.UDP}
	}

	srcCIDR := cfg.SrcCIDR
	if srcCIDR == "" {
		srcCIDR = defaultSrcCIDR
	}
	srcPrefix := netip.MustParsePrefix(srcCIDR).Masked()

	dstCIDR := cfg.DstCIDR
	if dstCIDR == "" {
		dstCIDR = defaultDstCIDR
	}
	dstPrefix := netip.MustParsePrefix(dstCIDR).Masked()

	srcPortMin, srcPortMax := resolvePortRange(cfg.SrcPortMin, cfg.SrcPortMax, defaultSrcPortMin)
	dstPortMin, dstPortMax := resolvePortRange(cfg.DstPortMin, cfg.DstPortMax, defaultPortMin)

	minPayload, maxPayload := resolvePayloadRange(cfg.MinPayload, cfg.MaxPayload)

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	var s1, s2 uint64
	if cfg.HasSeed {
		s1 = uint64(cfg.Seed)
		s2 = uint64(cfg.Seed) ^ 0x9e3779b97f4a7c15
	} else {
		var seedBytes [16]byte
		if _, err := rand.Read(seedBytes[:]); err == nil {
			s1 = binary.LittleEndian.Uint64(seedBytes[0:8])
			s2 = binary.LittleEndian.Uint64(seedBytes[8:16])
		} else {
			s1 = uint64(time.Now().UnixNano())
			s2 = s1 ^ 0x9e3779b97f4a7c15
		}
	}

	return &Generator{
		name:         name,
		protos:       protos,
		srcPrefix:    srcPrefix,
		dstPrefix:    dstPrefix,
		srcPortMin:   srcPortMin,
		srcPortMax:   srcPortMax,
		dstPortMin:   dstPortMin,
		dstPortMax:   dstPortMax,
		minPayload:   minPayload,
		maxPayload:   maxPayload,
		ingressIface: cfg.IngressIface,
		maxPackets:   cfg.MaxPackets,
		interval:     cfg.Interval,
		logger:       logger,
		rng:          mathrand.New(mathrand.NewPCG(s1, s2)),
	}, nil
}

func resolvePortRange(minPort, maxPort, defaultMin uint16) (uint16, uint16) {
	switch {
	case minPort == 0 && maxPort == 0:
		return defaultMin, defaultPortMax
	case minPort == 0:
		return defaultPortMin, maxPort
	case maxPort == 0:
		return minPort, defaultPortMax
	default:
		return minPort, maxPort
	}
}

func resolvePayloadRange(minLen, maxLen int) (int, int) {
	switch {
	case minLen == 0 && maxLen == 0:
		return defaultMinPayload, defaultMaxPayload
	case minLen > 0 && maxLen == 0:
		return minLen, minLen
	default:
		return minLen, maxLen
	}
}

// Name returns the module name.
func (g *Generator) Name() string { return g.name }

// Generated returns the total number of packets generated via Next, Generate,
// and Run.
func (g *Generator) Generated() uint64 { return g.generated.Load() }

// Status returns the generator's startup log message and attributes.
func (g *Generator) Status() (string, []slog.Attr) {
	protoNames := make([]string, len(g.protos))
	for i, p := range g.protos {
		protoNames[i] = p.String()
	}
	return "pktgen source active", []slog.Attr{
		slog.Any("protos", protoNames),
		slog.String("src_cidr", g.srcPrefix.String()),
		slog.String("dst_cidr", g.dstPrefix.String()),
		slog.Int("max_packets", g.maxPackets),
		slog.Duration("interval", g.interval),
	}
}

// Next generates and returns a single random TCP or UDP packet. Safe for
// concurrent use.
func (g *Generator) Next() *packet.Packet {
	g.mu.Lock()
	p := g.protos[g.rng.IntN(len(g.protos))]
	srcIP := randAddrInPrefix(g.rng, g.srcPrefix)
	dstIP := randAddrInPrefix(g.rng, g.dstPrefix)
	srcPort := randPort(g.rng, g.srcPortMin, g.srcPortMax)
	dstPort := randPort(g.rng, g.dstPortMin, g.dstPortMax)
	payloadLen := g.minPayload
	if span := g.maxPayload - g.minPayload; span > 0 {
		payloadLen += g.rng.IntN(span + 1)
	}
	payload := randBytes(g.rng, payloadLen)
	g.mu.Unlock()

	g.generated.Add(1)

	return &packet.Packet{
		Src:          netip.AddrPortFrom(srcIP, srcPort),
		Dst:          netip.AddrPortFrom(dstIP, dstPort),
		Proto:        p,
		Payload:      payload,
		Size:         uint32(len(payload)),
		IngressIface: g.ingressIface,
	}
}

// Generate returns a slice of n random packets. Returns nil if n <= 0.
func (g *Generator) Generate(n int) []*packet.Packet {
	if n <= 0 {
		return nil
	}
	out := make([]*packet.Packet, n)
	for i := range n {
		out[i] = g.Next()
	}
	return out
}

// Run emits generated packets into the engine until MaxPackets is reached (if
// configured) or ctx is canceled.
func (g *Generator) Run(ctx context.Context, emit engine.EmitFunc) error {
	if emit == nil {
		return fmt.Errorf("pktgen %q: emit function must not be nil", g.name)
	}

	var emitted int
	for {
		if ctx.Err() != nil {
			return nil
		}
		if g.maxPackets > 0 && emitted >= g.maxPackets {
			return nil
		}
		if emitted > 0 && g.interval > 0 {
			timer := time.NewTimer(g.interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}

		pkt := g.Next()
		if err := emit(ctx, pkt); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			g.logger.Error("pktgen emit error", "module", g.name, "err", err)
		}
		emitted++
	}
}

func randAddrInPrefix(rng *mathrand.Rand, p netip.Prefix) netip.Addr {
	addr := p.Addr()
	bits := p.Bits()
	if addr.Is4() {
		raw := addr.As4()
		base := binary.BigEndian.Uint32(raw[:])
		hostBits := 32 - bits
		var ip uint32
		switch hostBits {
		case 0:
			ip = base
		case 32:
			ip = rng.Uint32()
		default:
			mask := (uint32(1) << hostBits) - 1
			ip = base | (rng.Uint32() & mask)
		}
		var out [4]byte
		binary.BigEndian.PutUint32(out[:], ip)
		return netip.AddrFrom4(out)
	}

	raw := addr.As16()
	hi := binary.BigEndian.Uint64(raw[0:8])
	lo := binary.BigEndian.Uint64(raw[8:16])
	switch {
	case bits == 0:
		hi = rng.Uint64()
		lo = rng.Uint64()
	case bits < 64:
		hiMask := (uint64(1) << (64 - bits)) - 1
		hi |= rng.Uint64() & hiMask
		lo = rng.Uint64()
	case bits == 64:
		lo = rng.Uint64()
	case bits < 128:
		loMask := (uint64(1) << (128 - bits)) - 1
		lo |= rng.Uint64() & loMask
	}
	var out [16]byte
	binary.BigEndian.PutUint64(out[0:8], hi)
	binary.BigEndian.PutUint64(out[8:16], lo)
	return netip.AddrFrom16(out)
}

func randPort(rng *mathrand.Rand, minPort, maxPort uint16) uint16 {
	if minPort == maxPort {
		return minPort
	}
	return minPort + uint16(rng.IntN(int(maxPort-minPort)+1))
}

func randBytes(rng *mathrand.Rand, n int) []byte {
	if n == 0 {
		return nil
	}
	buf := make([]byte, n)
	i := 0
	for ; i+8 <= n; i += 8 {
		binary.LittleEndian.PutUint64(buf[i:i+8], rng.Uint64())
	}
	if i < n {
		var tail [8]byte
		binary.LittleEndian.PutUint64(tail[:], rng.Uint64())
		copy(buf[i:], tail[:n-i])
	}
	return buf
}
