// Package fault provides a netem-style fault-injection module.Transformer for
// darkoob, supporting probabilistic packet drops, latency with uniform jitter,
// and single-bit payload corruption without requiring Linux tc netem.
package fault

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

// Config configures a fault Injector transformer. Zero values pass all packets
// unchanged.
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
		return fmt.Errorf("fault drop_rate must be in [0, 1], got %v", c.DropRate)
	}
	if math.IsNaN(c.CorruptRate) || math.IsInf(c.CorruptRate, 0) || c.CorruptRate < 0 || c.CorruptRate > 1 {
		return fmt.Errorf("fault corrupt_rate must be in [0, 1], got %v", c.CorruptRate)
	}
	if c.Delay < 0 {
		return fmt.Errorf("fault delay must be non-negative, got %v", c.Delay)
	}
	if c.Jitter < 0 {
		return fmt.Errorf("fault jitter must be non-negative, got %v", c.Jitter)
	}
	return nil
}

// Injector is a concurrent fault-injection module.Transformer.
type Injector struct {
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
	_ module.Transformer     = (*Injector)(nil)
	_ module.MetricsReporter = (*Injector)(nil)
)

// New constructs a fault Injector transformer from cfg.
func New(cfg Config) (*Injector, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = "fault"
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

	return &Injector{
		name:        cfg.Name,
		dropRate:    cfg.DropRate,
		corruptRate: cfg.CorruptRate,
		delay:       cfg.Delay,
		jitter:      cfg.Jitter,
		rng:         mathrand.New(mathrand.NewPCG(s1, s2)),
	}, nil
}

// Name returns the transformer's module name.
func (fi *Injector) Name() string { return fi.name }

// Passed returns the total number of packets forwarded.
func (fi *Injector) Passed() uint64 { return fi.passed.Load() }

// Dropped returns the total number of packets dropped by fault injection.
func (fi *Injector) Dropped() uint64 { return fi.dropped.Load() }

// Delayed returns the total number of packets delayed.
func (fi *Injector) Delayed() uint64 { return fi.delayed.Load() }

// Corrupted returns the total number of packets whose payload was corrupted.
func (fi *Injector) Corrupted() uint64 { return fi.corrupted.Load() }

// Metrics implements module.MetricsReporter, exposing fault-injection counters.
func (fi *Injector) Metrics() []module.Metric {
	lbl := map[string]string{"fault": fi.name}
	return []module.Metric{
		{
			Name:   "darkoob_fault_packets_passed_total",
			Help:   "Total packets passed through the fault injector.",
			Type:   "counter",
			Labels: lbl,
			Value:  float64(fi.passed.Load()),
		},
		{
			Name:   "darkoob_fault_packets_dropped_total",
			Help:   "Total packets dropped by the fault injector.",
			Type:   "counter",
			Labels: lbl,
			Value:  float64(fi.dropped.Load()),
		},
		{
			Name:   "darkoob_fault_packets_delayed_total",
			Help:   "Total packets delayed by the fault injector.",
			Type:   "counter",
			Labels: lbl,
			Value:  float64(fi.delayed.Load()),
		},
		{
			Name:   "darkoob_fault_packets_corrupted_total",
			Help:   "Total packets corrupted by the fault injector.",
			Type:   "counter",
			Labels: lbl,
			Value:  float64(fi.corrupted.Load()),
		},
	}
}

// Process applies configured drop, delay/jitter, and payload corruption faults
// to pkt. Delay honors ctx cancellation cleanly.
func (fi *Injector) Process(ctx context.Context, pkt *packet.Packet) (*packet.Packet, module.Action, error) {
	if pkt == nil {
		return nil, module.Drop, fmt.Errorf("fault %q: nil packet", fi.name)
	}

	if fi.dropRate > 0 && (fi.dropRate >= 1 || fi.randFloat64() < fi.dropRate) {
		fi.dropped.Add(1)
		return nil, module.Drop, nil
	}

	if d := fi.computeDelay(); d > 0 {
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
		fi.delayed.Add(1)
	}

	if fi.corruptRate > 0 && len(pkt.Payload) > 0 && (fi.corruptRate >= 1 || fi.randFloat64() < fi.corruptRate) {
		buf := bytes.Clone(pkt.Payload)
		byteIdx, bitIdx := fi.randBitPos(len(buf))
		buf[byteIdx] ^= 1 << bitIdx
		pkt.SetPayload(buf)
		fi.corrupted.Add(1)
	}

	fi.passed.Add(1)
	return pkt, module.Continue, nil
}

func (fi *Injector) computeDelay() time.Duration {
	if fi.delay == 0 && fi.jitter == 0 {
		return 0
	}
	if fi.jitter == 0 {
		return fi.delay
	}
	fi.mu.Lock()
	// Uniform in [-jitter, +jitter].
	span := int64(fi.jitter)*2 + 1
	offset := time.Duration(fi.rng.Int64N(span)) - fi.jitter
	fi.mu.Unlock()
	return max(fi.delay+offset, 0)
}

func (fi *Injector) randFloat64() float64 {
	fi.mu.Lock()
	v := fi.rng.Float64()
	fi.mu.Unlock()
	return v
}

func (fi *Injector) randBitPos(n int) (byteIdx int, bitIdx uint) {
	fi.mu.Lock()
	byteIdx = fi.rng.IntN(n)
	bitIdx = uint(fi.rng.IntN(8))
	fi.mu.Unlock()
	return byteIdx, bitIdx
}
