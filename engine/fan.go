package engine

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/mazdakn/darkoob/net/packet"
)

const defaultChannelBufferSize = 256

// Backpressure controls how FanOut behaves when a branch channel is full.
type Backpressure uint8

const (
	// BackpressureBlock waits until buffer space is available or ctx is canceled.
	BackpressureBlock Backpressure = iota
	// BackpressureDropNewest drops the incoming packet for the congested branch
	// without stalling upstream producers or sibling branches.
	BackpressureDropNewest
)

// FanOutStats holds counter snapshots for a FanOut connector.
type FanOutStats struct {
	Name       string
	PacketsIn  uint64
	Dispatched uint64
	Dropped    uint64
	Errors     uint64
}

// FanOutConfig configures a goroutine-backed broadcast FanOut connector.
type FanOutConfig struct {
	Name         string
	Branches     []Output
	BufferSize   int
	Backpressure Backpressure
}

type fanOutRun struct {
	chans    []chan *packet.Packet
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

// FanOut implements Output and broadcasts cloned packets across N downstream
// outputs connected via goroutines and bounded channels managed by Engine.
type FanOut struct {
	name         string
	branches     []Output
	bufSize      int
	backpressure Backpressure

	mu     sync.RWMutex
	active atomic.Pointer[fanOutRun]

	packetsIn  atomic.Uint64
	dispatched atomic.Uint64
	dropped    atomic.Uint64
	errors     atomic.Uint64
}

var (
	_ Output          = (*FanOut)(nil)
	_ ControlOutput   = (*FanOut)(nil)
	_ MetricsReporter = (*FanOut)(nil)
)

func validateBranches(kind, name string, branches []Output) error {
	if name == "" {
		return fmt.Errorf("%s name must not be empty", kind)
	}
	if len(branches) == 0 {
		return fmt.Errorf("%s %q: at least one branch is required", kind, name)
	}
	for _, out := range branches {
		if out == nil {
			return fmt.Errorf("%s %q: branch output must not be nil", kind, name)
		}
	}
	return nil
}

// NewFanOut creates a goroutine-backed broadcast FanOut connector.
func NewFanOut(cfg FanOutConfig) (*FanOut, error) {
	if err := validateBranches("fan-out", cfg.Name, cfg.Branches); err != nil {
		return nil, err
	}
	if cfg.BufferSize < 0 {
		return nil, fmt.Errorf("fan-out %q: buffer size must be positive, got %d", cfg.Name, cfg.BufferSize)
	}
	if cfg.BufferSize == 0 {
		cfg.BufferSize = defaultChannelBufferSize
	}
	return &FanOut{
		name:         cfg.Name,
		branches:     slices.Clone(cfg.Branches),
		bufSize:      cfg.BufferSize,
		backpressure: cfg.Backpressure,
	}, nil
}

// Name returns the FanOut identifier.
func (f *FanOut) Name() string {
	return f.name
}

func (f *FanOut) start(ctx context.Context, onErr func(stage string, err error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.active.Load() != nil {
		return
	}

	run := &fanOutRun{
		chans:  make([]chan *packet.Packet, len(f.branches)),
		stopCh: make(chan struct{}),
	}
	for i, branch := range f.branches {
		ch := make(chan *packet.Packet, f.bufSize)
		run.chans[i] = ch
		b := branch
		run.wg.Go(func() {
			for pkt := range ch {
				var err error
				if pkt.EOF {
					if co, ok := b.(ControlOutput); ok {
						err = co.WriteControl(ctx, pkt)
					}
				} else {
					err = b.Write(ctx, pkt)
				}
				if err != nil {
					if isCtxDone(err) {
						continue
					}
					f.errors.Add(1)
					if onErr != nil {
						onErr(fmt.Sprintf("fanout:%s->%s", f.name, b.Name()), err)
					}
				}
			}
		})
	}
	f.active.Store(run)
}

func (f *FanOut) stop() {
	if run := f.active.Load(); run != nil {
		run.stopOnce.Do(func() { close(run.stopCh) })
	}

	f.mu.Lock()
	run := f.active.Swap(nil)
	f.mu.Unlock()

	if run == nil {
		return
	}
	for _, ch := range run.chans {
		close(ch)
	}
	run.wg.Wait()
}

// Write broadcasts cloned copies of pkt to every branch. It must be called
// while Engine is running.
func (f *FanOut) Write(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		f.errors.Add(1)
		return fmt.Errorf("fan-out %q: nil packet", f.name)
	}
	if pkt.EOF {
		return f.WriteControl(ctx, pkt)
	}

	f.mu.RLock()
	defer f.mu.RUnlock()

	run := f.active.Load()
	if run == nil {
		f.errors.Add(1)
		return fmt.Errorf("fan-out %q: not started", f.name)
	}

	f.packetsIn.Add(1)

	// Clone for each branch except the last so parallel goroutines never share
	// mutable Payload slices or Meta maps while avoiding an extra allocation on
	// the final branch.
	last := len(run.chans) - 1
	for i, ch := range run.chans {
		if f.backpressure == BackpressureDropNewest {
			select {
			case <-run.stopCh:
				f.dropped.Add(uint64(len(run.chans) - i))
				return context.Canceled
			default:
			}
			if len(ch) == cap(ch) {
				f.dropped.Add(1)
				continue
			}
		}
		outPkt := pkt
		if i < last {
			outPkt = pkt.Clone()
		}
		if err := f.enqueue(ctx, ch, run.stopCh, outPkt); err != nil {
			if rem := last - i; rem > 0 {
				f.dropped.Add(uint64(rem))
			}
			return err
		}
	}
	return nil
}

// WriteControl enqueues a transport control packet (such as pkt.EOF) onto each
// branch that implements ControlOutput, preserving FIFO ordering behind prior
// data packets without incrementing data-plane packet counters.
func (f *FanOut) WriteControl(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		return fmt.Errorf("fan-out %q: nil packet", f.name)
	}

	f.mu.RLock()
	defer f.mu.RUnlock()

	run := f.active.Load()
	if run == nil {
		return fmt.Errorf("fan-out %q: not started", f.name)
	}

	lastControl := -1
	for i, b := range f.branches {
		if _, ok := b.(ControlOutput); ok {
			lastControl = i
		}
	}
	if lastControl < 0 {
		return nil
	}

	for i := 0; i <= lastControl; i++ {
		if _, ok := f.branches[i].(ControlOutput); !ok {
			continue
		}
		ch := run.chans[i]
		if f.backpressure == BackpressureDropNewest {
			select {
			case <-run.stopCh:
				return context.Canceled
			default:
			}
			if len(ch) == cap(ch) {
				continue
			}
		}
		outPkt := pkt
		if i < lastControl {
			outPkt = pkt.Clone()
		}
		if err := f.enqueueControl(ctx, ch, run.stopCh, outPkt); err != nil {
			return err
		}
	}
	return nil
}

func (f *FanOut) enqueueControl(ctx context.Context, ch chan *packet.Packet, stopCh <-chan struct{}, pkt *packet.Packet) error {
	if f.backpressure == BackpressureDropNewest {
		select {
		case <-stopCh:
			return context.Canceled
		case ch <- pkt:
		default:
		}
		return nil
	}

	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	select {
	case <-stopCh:
		return context.Canceled
	case <-ctxDone:
		return ctx.Err()
	default:
	}

	select {
	case ch <- pkt:
		return nil
	case <-stopCh:
		return context.Canceled
	case <-ctxDone:
		return ctx.Err()
	}
}

func (f *FanOut) enqueue(ctx context.Context, ch chan *packet.Packet, stopCh <-chan struct{}, pkt *packet.Packet) error {
	if f.backpressure == BackpressureDropNewest {
		select {
		case <-stopCh:
			f.dropped.Add(1)
			return context.Canceled
		case ch <- pkt:
			f.dispatched.Add(1)
		default:
			f.dropped.Add(1)
		}
		return nil
	}

	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	select {
	case <-stopCh:
		f.dropped.Add(1)
		return context.Canceled
	case <-ctxDone:
		f.dropped.Add(1)
		return ctx.Err()
	default:
	}

	select {
	case ch <- pkt:
		f.dispatched.Add(1)
		return nil
	case <-stopCh:
		f.dropped.Add(1)
		return context.Canceled
	case <-ctxDone:
		f.dropped.Add(1)
		return ctx.Err()
	}
}

// Stats returns a point-in-time snapshot of the FanOut's counters.
func (f *FanOut) Stats() FanOutStats {
	return FanOutStats{
		Name:       f.name,
		PacketsIn:  f.packetsIn.Load(),
		Dispatched: f.dispatched.Load(),
		Dropped:    f.dropped.Load(),
		Errors:     f.errors.Load(),
	}
}

// Metrics implements MetricsReporter, exposing per-fanout packet counters.
func (f *FanOut) Metrics() []Metric {
	s := f.Stats()
	lbl := map[string]string{"fanout": f.name}
	return []Metric{
		{Name: "darkoob_fanout_packets_in_total", Help: "Total packets entering a fanout.", Type: "counter", Labels: lbl, Value: float64(s.PacketsIn)},
		{Name: "darkoob_fanout_dispatched_total", Help: "Total branch dispatches from a fanout.", Type: "counter", Labels: lbl, Value: float64(s.Dispatched)},
		{Name: "darkoob_fanout_dropped_total", Help: "Total packets dropped by a fanout.", Type: "counter", Labels: lbl, Value: float64(s.Dropped)},
		{Name: "darkoob_fanout_errors_total", Help: "Total branch write errors in a fanout.", Type: "counter", Labels: lbl, Value: float64(s.Errors)},
	}
}
