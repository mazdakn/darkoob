// Package impair provides a netem-style fault-injection module.Transformer for
// darkoob, supporting probabilistic packet drops, latency with uniform jitter,
// and single-bit payload corruption without requiring Linux tc netem.
package impair

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	mathrand "math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
)

// Config configures a fault-injecting Impair transformer. Zero values pass all
// packets unchanged.
type Config struct {
	Name        string
	DropRate    float64
	CorruptRate float64
	Delay       time.Duration
	Jitter      time.Duration
	Seed        int64
	HasSeed     bool
}

// Validate checks c for out-of-range probabilities or negative durations.
func (c Config) Validate() error {
	if math.IsNaN(c.DropRate) || math.IsInf(c.DropRate, 0) || c.DropRate < 0 || c.DropRate > 1 {
		return fmt.Errorf("impair drop_rate must be in [0, 1], got %v", c.DropRate)
	}
	if math.IsNaN(c.CorruptRate) || math.IsInf(c.CorruptRate, 0) || c.CorruptRate < 0 || c.CorruptRate > 1 {
		return fmt.Errorf("impair corrupt_rate must be in [0, 1], got %v", c.CorruptRate)
	}
	if c.Delay < 0 {
		return fmt.Errorf("impair delay must be non-negative, got %v", c.Delay)
	}
	if c.Jitter < 0 {
		return fmt.Errorf("impair jitter must be non-negative, got %v", c.Jitter)
	}
	return nil
}

// Impair is a concurrent fault-injection module.Transformer.
type Impair struct {
	name        string
	dropRate    float64
	corruptRate float64
	delay       time.Duration
	jitter      time.Duration

	mu  sync.Mutex
	rng *mathrand.Rand

	passed    atomic.Uint64
	dropped   atomic.Uint64
	delayed   atomic.Uint64
	corrupted atomic.Uint64
}

var (
	_ module.Transformer     = (*Impair)(nil)
	_ module.MetricsReporter = (*Impair)(nil)
)

// New constructs an Impair transformer from cfg.
func New(cfg Config) (*Impair, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "impair"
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

	return &Impair{
		name:        cfg.Name,
		dropRate:    cfg.DropRate,
		corruptRate: cfg.CorruptRate,
		delay:       cfg.Delay,
		jitter:      cfg.Jitter,
		rng:         mathrand.New(mathrand.NewPCG(s1, s2)),
	}, nil
}

// Name returns the transformer's module name.
func (im *Impair) Name() string { return im.name }

// Passed returns the total number of packets forwarded.
func (im *Impair) Passed() uint64 { return im.passed.Load() }

// Dropped returns the total number of packets dropped by fault injection.
func (im *Impair) Dropped() uint64 { return im.dropped.Load() }

// Delayed returns the total number of packets delayed.
func (im *Impair) Delayed() uint64 { return im.delayed.Load() }

// Corrupted returns the total number of packets whose payload was corrupted.
func (im *Impair) Corrupted() uint64 { return im.corrupted.Load() }

// Metrics implements module.MetricsReporter, exposing fault-injection counters.
func (im *Impair) Metrics() []module.Metric {
	lbl := map[string]string{"impair": im.name}
	return []module.Metric{
		{
			Name:   "darkoob_impair_packets_passed_total",
			Help:   "Total packets passed through the fault injector.",
			Type:   "counter",
			Labels: lbl,
			Value:  float64(im.passed.Load()),
		},
		{
			Name:   "darkoob_impair_packets_dropped_total",
			Help:   "Total packets dropped by the fault injector.",
			Type:   "counter",
			Labels: lbl,
			Value:  float64(im.dropped.Load()),
		},
		{
			Name:   "darkoob_impair_packets_delayed_total",
			Help:   "Total packets delayed by the fault injector.",
			Type:   "counter",
			Labels: lbl,
			Value:  float64(im.delayed.Load()),
		},
		{
			Name:   "darkoob_impair_packets_corrupted_total",
			Help:   "Total packets corrupted by the fault injector.",
			Type:   "counter",
			Labels: lbl,
			Value:  float64(im.corrupted.Load()),
		},
	}
}

// Process applies configured drop, delay/jitter, and payload corruption faults
// to pkt. Delay honors ctx cancellation cleanly.
func (im *Impair) Process(ctx context.Context, pkt *packet.Packet) (*packet.Packet, module.Action, error) {
	if pkt == nil {
		return nil, module.Drop, fmt.Errorf("impair %q: nil packet", im.name)
	}

	if im.dropRate > 0 && (im.dropRate >= 1 || im.randFloat64() < im.dropRate) {
		im.dropped.Add(1)
		return nil, module.Drop, nil
	}

	if d := im.computeDelay(); d > 0 {
		if ctx != nil && ctx.Done() != nil {
			timer := time.NewTimer(d)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, module.Drop, ctx.Err()
			case <-timer.C:
			}
		} else {
			time.Sleep(d)
		}
		im.delayed.Add(1)
	}

	if im.corruptRate > 0 && len(pkt.Payload) > 0 && (im.corruptRate >= 1 || im.randFloat64() < im.corruptRate) {
		buf := bytes.Clone(pkt.Payload)
		byteIdx, bitIdx := im.randBitPos(len(buf))
		buf[byteIdx] ^= 1 << bitIdx
		pkt.SetPayload(buf)
		im.corrupted.Add(1)
	}

	im.passed.Add(1)
	return pkt, module.Continue, nil
}

func (im *Impair) computeDelay() time.Duration {
	if im.delay == 0 && im.jitter == 0 {
		return 0
	}
	if im.jitter == 0 {
		return im.delay
	}
	im.mu.Lock()
	// Uniform in [-jitter, +jitter].
	span := int64(im.jitter)*2 + 1
	offset := time.Duration(im.rng.Int64N(span)) - im.jitter
	im.mu.Unlock()
	return max(im.delay+offset, 0)
}

func (im *Impair) randFloat64() float64 {
	im.mu.Lock()
	v := im.rng.Float64()
	im.mu.Unlock()
	return v
}

func (im *Impair) randBitPos(n int) (byteIdx int, bitIdx uint) {
	im.mu.Lock()
	byteIdx = im.rng.IntN(n)
	bitIdx = uint(im.rng.IntN(8))
	im.mu.Unlock()
	return byteIdx, bitIdx
}
