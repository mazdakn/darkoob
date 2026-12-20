// Package ratelimit provides a sliding-window rate-limiting module.Transformer
// for darkoob. It uses a fixed-memory weighted two-bucket sliding window
// counter (O(1) time and O(1) space per key) supporting packet-rate and/or
// byte-rate limits scoped globally, per source IP, per destination IP, or per
// flow.
package ratelimit

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

const (
	defaultWindow  = time.Second
	defaultMaxKeys = 65536
)

// UnlimitedKeys disables the tracked key cap in Config.MaxKeys for keyed
// scopes. Leaving MaxKeys at its zero value applies the safe default cap
// (65536).
const UnlimitedKeys = -1

// Scope determines how packets are grouped into sliding-window buckets.
type Scope uint8

const (
	// ScopeGlobal applies a single shared limit across all packets.
	ScopeGlobal Scope = iota
	// ScopeSrcIP applies an independent limit per normalized source IP address.
	ScopeSrcIP
	// ScopeDstIP applies an independent limit per normalized destination IP address.
	ScopeDstIP
	// ScopeFlow applies an independent limit per tracked flow ID (falling back
	// to the packet's normalized 5-tuple when flow tracking is disabled).
	ScopeFlow
)

// String returns the canonical lowercase scope name.
func (s Scope) String() string {
	switch s {
	case ScopeGlobal:
		return "global"
	case ScopeSrcIP:
		return "src_ip"
	case ScopeDstIP:
		return "dst_ip"
	case ScopeFlow:
		return "flow"
	default:
		return fmt.Sprintf("scope(%d)", s)
	}
}

// ParseScope parses a scope name ("global", "src_ip", "dst_ip", "flow").
func ParseScope(s string) (Scope, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "global":
		return ScopeGlobal, nil
	case "src_ip", "src":
		return ScopeSrcIP, nil
	case "dst_ip", "dst":
		return ScopeDstIP, nil
	case "flow":
		return ScopeFlow, nil
	default:
		return ScopeGlobal, fmt.Errorf("unknown ratelimit scope %q (supported: global, src_ip, dst_ip, flow)", s)
	}
}

// Config configures a sliding-window Limiter. At least one of MaxPackets or
// MaxBytes must be greater than zero.
type Config struct {
	Name       string
	Scope      Scope
	Window     time.Duration
	MaxPackets uint64
	MaxBytes   uint64
	MaxKeys    int
	// Now optionally overrides the clock for deterministic unit tests.
	Now func() time.Time
}

// Validate checks c for invalid limits, scope, or window duration.
func (c Config) Validate() error {
	if c.Scope > ScopeFlow {
		return fmt.Errorf("invalid ratelimit scope %v", c.Scope)
	}
	if c.Window < 0 {
		return fmt.Errorf("ratelimit window must be positive, got %v", c.Window)
	}
	if c.MaxPackets == 0 && c.MaxBytes == 0 {
		return fmt.Errorf("ratelimit requires at least one of max_packets or max_bytes")
	}
	if c.MaxKeys < UnlimitedKeys {
		return fmt.Errorf("ratelimit max_keys must be >= %d, got %d", UnlimitedKeys, c.MaxKeys)
	}
	return nil
}

type limitKey struct {
	flowID  flow.ID
	srcAddr netip.Addr
	dstAddr netip.Addr
	srcPort uint16
	dstPort uint16
	proto   proto.Proto
}

type windowBucket struct {
	slot        int64
	prevPackets uint64
	curPackets  uint64
	prevBytes   uint64
	curBytes    uint64
}

func (b *windowBucket) advance(slot int64) {
	switch slot {
	case b.slot:
		return
	case b.slot + 1:
		b.prevPackets = b.curPackets
		b.curPackets = 0
		b.prevBytes = b.curBytes
		b.curBytes = 0
		b.slot = slot
	default:
		b.prevPackets = 0
		b.curPackets = 0
		b.prevBytes = 0
		b.curBytes = 0
		b.slot = slot
	}
}

func (b *windowBucket) allow(slot int64, prevWeight float64, maxPkts, maxBytes, pktBytes uint64) bool {
	b.advance(slot)

	if maxPkts > 0 {
		effPkts := float64(b.prevPackets)*prevWeight + float64(b.curPackets)
		if effPkts+1 > float64(maxPkts) {
			return false
		}
	}
	if maxBytes > 0 {
		effBytes := float64(b.prevBytes)*prevWeight + float64(b.curBytes)
		if effBytes+float64(pktBytes) > float64(maxBytes) {
			return false
		}
	}

	b.curPackets++
	b.curBytes += pktBytes
	return true
}

// Limiter is a concurrent sliding-window rate-limiting module.Transformer.
type Limiter struct {
	name       string
	scope      Scope
	window     time.Duration
	maxPackets uint64
	maxBytes   uint64
	maxKeys    int
	nowFn      func() time.Time
	epoch      time.Time

	mu      sync.Mutex
	global  windowBucket
	buckets map[limitKey]*windowBucket

	allowed atomic.Uint64
	dropped atomic.Uint64
}

var (
	_ module.Transformer     = (*Limiter)(nil)
	_ module.MetricsReporter = (*Limiter)(nil)
)

// New constructs a sliding-window Limiter from cfg.
func New(cfg Config) (*Limiter, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "ratelimit"
	}
	if cfg.Window == 0 {
		cfg.Window = defaultWindow
	}
	maxKeys := cfg.MaxKeys
	switch maxKeys {
	case 0:
		maxKeys = defaultMaxKeys
	case UnlimitedKeys:
		maxKeys = 0
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	l := &Limiter{
		name:       cfg.Name,
		scope:      cfg.Scope,
		window:     cfg.Window,
		maxPackets: cfg.MaxPackets,
		maxBytes:   cfg.MaxBytes,
		maxKeys:    maxKeys,
		nowFn:      nowFn,
		epoch:      nowFn(),
	}
	if cfg.Scope != ScopeGlobal {
		l.buckets = make(map[limitKey]*windowBucket)
	}
	return l, nil
}

// Name returns the transformer's module name.
func (l *Limiter) Name() string { return l.name }

// Allowed returns the total number of packets admitted by this limiter.
func (l *Limiter) Allowed() uint64 { return l.allowed.Load() }

// Dropped returns the total number of packets dropped by this limiter.
func (l *Limiter) Dropped() uint64 { return l.dropped.Load() }

// ActiveKeys returns the current number of tracked keys (1 for global scope).
func (l *Limiter) ActiveKeys() int {
	if l.scope == ScopeGlobal {
		return 1
	}
	l.mu.Lock()
	n := len(l.buckets)
	l.mu.Unlock()
	return n
}

// Metrics implements module.MetricsReporter, exposing allowed/dropped packet
// counters and active key count.
func (l *Limiter) Metrics() []module.Metric {
	lbl := map[string]string{
		"ratelimit": l.name,
		"scope":     l.scope.String(),
	}
	return []module.Metric{
		{
			Name:   "darkoob_ratelimit_packets_allowed_total",
			Help:   "Total packets admitted by a sliding-window rate limiter.",
			Type:   "counter",
			Labels: lbl,
			Value:  float64(l.allowed.Load()),
		},
		{
			Name:   "darkoob_ratelimit_packets_dropped_total",
			Help:   "Total packets dropped by a sliding-window rate limiter.",
			Type:   "counter",
			Labels: lbl,
			Value:  float64(l.dropped.Load()),
		},
		{
			Name:   "darkoob_ratelimit_active_keys",
			Help:   "Current number of active rate-limiter keys.",
			Type:   "gauge",
			Labels: lbl,
			Value:  float64(l.ActiveKeys()),
		},
	}
}

// Process evaluates pkt against the configured sliding window and returns
// module.Continue if admitted or module.Drop if the limit is exceeded.
func (l *Limiter) Process(_ context.Context, pkt *packet.Packet) (*packet.Packet, module.Action, error) {
	if pkt == nil {
		return nil, module.Drop, fmt.Errorf("ratelimit %q: nil packet", l.name)
	}

	pktBytes := uint64(pkt.Size)
	if pktBytes == 0 {
		pktBytes = uint64(len(pkt.Payload))
	}

	since := max(l.nowFn().Sub(l.epoch), 0)
	slot := int64(since / l.window)
	elapsed := since % l.window
	prevWeight := float64(l.window-elapsed) / float64(l.window)

	var ok bool
	if l.scope == ScopeGlobal {
		l.mu.Lock()
		ok = l.global.allow(slot, prevWeight, l.maxPackets, l.maxBytes, pktBytes)
		l.mu.Unlock()
	} else {
		key := l.keyFor(pkt)
		ok = l.allowKeyed(key, slot, prevWeight, pktBytes)
	}

	if !ok {
		l.dropped.Add(1)
		return nil, module.Drop, nil
	}
	l.allowed.Add(1)
	return pkt, module.Continue, nil
}

func (l *Limiter) allowKeyed(key limitKey, slot int64, prevWeight float64, pktBytes uint64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, exists := l.buckets[key]
	if !exists {
		if l.maxKeys > 0 && len(l.buckets) >= l.maxKeys {
			l.evictStaleLocked(slot)
			if len(l.buckets) >= l.maxKeys {
				return false
			}
		}
		b = &windowBucket{slot: slot}
		l.buckets[key] = b
	}
	return b.allow(slot, prevWeight, l.maxPackets, l.maxBytes, pktBytes)
}

func (l *Limiter) evictStaleLocked(curSlot int64) {
	for k, b := range l.buckets {
		// Any bucket strictly older than curSlot-1 has zero overlap with the
		// current sliding window.
		if b.slot+1 < curSlot {
			delete(l.buckets, k)
		}
	}
}

func (l *Limiter) keyFor(pkt *packet.Packet) limitKey {
	switch l.scope {
	case ScopeSrcIP:
		return limitKey{srcAddr: pkt.Src.Addr().Unmap()}
	case ScopeDstIP:
		return limitKey{dstAddr: pkt.Dst.Addr().Unmap()}
	case ScopeFlow:
		if pkt.Flow != nil {
			return limitKey{flowID: pkt.Flow.ID()}
		}
		return limitKey{
			srcAddr: pkt.Src.Addr().Unmap(),
			dstAddr: pkt.Dst.Addr().Unmap(),
			srcPort: pkt.Src.Port(),
			dstPort: pkt.Dst.Port(),
			proto:   pkt.Proto,
		}
	default:
		return limitKey{}
	}
}
