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

type dispatchCounters struct {
	packetsIn  atomic.Uint64
	dispatched atomic.Uint64
	dropped    atomic.Uint64
	errors     atomic.Uint64
}

func (c *dispatchCounters) load() (in, dispatched, dropped, errs uint64) {
	return c.packetsIn.Load(), c.dispatched.Load(), c.dropped.Load(), c.errors.Load()
}

func (c *dispatchCounters) metrics(kind, name, dispatchedHelp string) []Metric {
	in, dispatched, dropped, errs := c.load()
	return counterMetrics(kind, name,
		counterSample{"darkoob_" + kind + "_packets_in_total", "Total packets entering a " + kind + ".", in},
		counterSample{"darkoob_" + kind + "_dispatched_total", dispatchedHelp, dispatched},
		counterSample{"darkoob_" + kind + "_dropped_total", "Total packets dropped by a " + kind + ".", dropped},
		counterSample{"darkoob_" + kind + "_errors_total", "Total branch write errors in a " + kind + ".", errs},
	)
}

// FanOut implements Output and broadcasts cloned packets across N downstream
// outputs connected via goroutines and bounded channels managed by Engine.
type FanOut struct {
	name            string
	branches        []Output
	controlBranches []int
	bufSize         int
	backpressure    Backpressure

	mu     sync.RWMutex
	active atomic.Pointer[fanOutRun]
	_      [64]byte // isolate read-mostly mu/active from hot dispatchCounters

	dispatchCounters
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

func controlBranchIndices(branches []Output) []int {
	var indices []int
	for i, b := range branches {
		if _, ok := b.(ControlOutput); ok {
			indices = append(indices, i)
		}
	}
	return indices
}

// NewFanOut creates a goroutine-backed broadcast FanOut connector.
func NewFanOut(cfg FanOutConfig) (*FanOut, error) {
	if err := validateBranches("fan-out", cfg.Name, cfg.Branches); err != nil {
		return nil, err
	}
	if cfg.BufferSize < 0 {
		return nil, fmt.Errorf("fan-out %q: buffer size must be non-negative, got %d", cfg.Name, cfg.BufferSize)
	}
	if cfg.BufferSize == 0 {
		cfg.BufferSize = defaultChannelBufferSize
	}
	branches := slices.Clone(cfg.Branches)
	return &FanOut{
		name:            cfg.Name,
		branches:        branches,
		controlBranches: controlBranchIndices(branches),
		bufSize:         cfg.BufferSize,
		backpressure:    cfg.Backpressure,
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
	return f.dispatch(ctx, pkt, false)
}

// WriteControl enqueues a transport control packet (such as pkt.EOF) onto each
// branch that implements ControlOutput, preserving FIFO ordering behind prior
// data packets without incrementing data-plane packet counters.
func (f *FanOut) WriteControl(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		return fmt.Errorf("fan-out %q: nil packet", f.name)
	}
	return f.dispatch(ctx, pkt, true)
}

func (f *FanOut) dispatch(ctx context.Context, pkt *packet.Packet, control bool) error {
	f.mu.RLock()
	defer f.mu.RUnlock()

	run := f.active.Load()
	if run == nil {
		if !control {
			f.errors.Add(1)
		}
		return fmt.Errorf("fan-out %q: not started", f.name)
	}

	count := len(run.chans)
	if control {
		count = len(f.controlBranches)
		if count == 0 {
			return nil
		}
	} else {
		f.packetsIn.Add(1)
	}

	last := count - 1
	trackStats := !control

	// Clone for each branch except the last so parallel goroutines never share
	// mutable Payload slices or Meta maps while avoiding an extra allocation on
	// the final branch.
	for pos := range count {
		idx := pos
		if control {
			idx = f.controlBranches[pos]
		}
		ch := run.chans[idx]
		if !control && f.backpressure == BackpressureDropNewest {
			select {
			case <-run.stopCh:
				if trackStats {
					f.dropped.Add(uint64(count - pos))
				}
				return context.Canceled
			default:
			}
			if len(ch) == cap(ch) {
				if trackStats {
					f.dropped.Add(1)
				}
				continue
			}
			outPkt := pkt
			if pos < last {
				outPkt = pkt.Clone()
			}
			select {
			case <-run.stopCh:
				if trackStats {
					f.dropped.Add(uint64(count - pos))
				}
				return context.Canceled
			case ch <- outPkt:
				if trackStats {
					f.dispatched.Add(1)
				}
			default:
				if trackStats {
					f.dropped.Add(1)
				}
			}
			continue
		}

		outPkt := pkt
		if pos < last {
			outPkt = pkt.Clone()
		}
		if err := f.enqueueBlock(ctx, ch, run.stopCh, outPkt, trackStats); err != nil {
			if trackStats {
				f.dropped.Add(uint64(count - pos))
			}
			return err
		}
	}
	return nil
}

func (f *FanOut) enqueueBlock(ctx context.Context, ch chan *packet.Packet, stopCh <-chan struct{}, pkt *packet.Packet, trackStats bool) error {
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
		if trackStats {
			f.dispatched.Add(1)
		}
		return nil
	case <-stopCh:
		return context.Canceled
	case <-ctxDone:
		return ctx.Err()
	}
}

// Stats returns a point-in-time snapshot of the FanOut's counters.
func (f *FanOut) Stats() FanOutStats {
	in, dispatched, dropped, errs := f.load()
	return FanOutStats{
		Name:       f.name,
		PacketsIn:  in,
		Dispatched: dispatched,
		Dropped:    dropped,
		Errors:     errs,
	}
}

// Metrics implements MetricsReporter, exposing per-fanout packet counters.
func (f *FanOut) Metrics() []Metric {
	return f.metrics("fanout", f.name, "Total branch dispatches from a fanout.")
}
