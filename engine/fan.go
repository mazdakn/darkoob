package engine

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/mazdakn/darkoob/module"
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

// RouteFunc selects a single branch index for pkt in routed FanOut mode.
// Returning an out-of-range index (e.g. -1) drops the packet.
type RouteFunc func(pkt *packet.Packet) int

// FanOutStats holds counter snapshots for a FanOut connector.
type FanOutStats struct {
	Name       string
	PacketsIn  uint64
	Dispatched uint64
	Dropped    uint64
	Errors     uint64
}

// FanOutOption configures a FanOut connector.
type FanOutOption func(*FanOut) error

// WithBranches registers downstream Output targets, each served by its own
// goroutine and bounded channel.
func WithBranches(outs ...module.Output) FanOutOption {
	return func(f *FanOut) error {
		for _, out := range outs {
			if out == nil {
				return fmt.Errorf("fan-out %q: branch output must not be nil", f.name)
			}
			f.branches = append(f.branches, out)
		}
		return nil
	}
}

// WithFanOutBufferSize sets the per-branch channel capacity.
func WithFanOutBufferSize(n int) FanOutOption {
	return func(f *FanOut) error {
		if n <= 0 {
			return fmt.Errorf("fan-out %q: buffer size must be positive, got %d", f.name, n)
		}
		f.bufSize = n
		return nil
	}
}

// WithBackpressure sets the channel congestion strategy for FanOut.
func WithBackpressure(bp Backpressure) FanOutOption {
	return func(f *FanOut) error {
		f.backpressure = bp
		return nil
	}
}

// WithRouter switches FanOut from broadcast mode (deliver a clone to every
// branch) to routed mode (deliver to the single branch chosen by fn).
func WithRouter(fn RouteFunc) FanOutOption {
	return func(f *FanOut) error {
		if fn == nil {
			return fmt.Errorf("fan-out %q: router function must not be nil", f.name)
		}
		f.router = fn
		return nil
	}
}

// FanOut implements module.Output and fans packets out across N downstream
// outputs connected via goroutines and bounded channels managed by Engine.
type FanOut struct {
	name         string
	branches     []module.Output
	bufSize      int
	backpressure Backpressure
	router       RouteFunc

	mu      sync.RWMutex
	chans   []chan *packet.Packet
	started bool
	wg      sync.WaitGroup

	stopMu   sync.Mutex
	stopCh   chan struct{}
	stopping bool

	packetsIn  atomic.Uint64
	dispatched atomic.Uint64
	dropped    atomic.Uint64
	errors     atomic.Uint64
}

var _ module.Output = (*FanOut)(nil)

// NewFanOut creates a goroutine-backed FanOut connector.
func NewFanOut(name string, opts ...FanOutOption) (*FanOut, error) {
	if name == "" {
		return nil, fmt.Errorf("fan-out name must not be empty")
	}
	f := &FanOut{
		name:         name,
		bufSize:      defaultChannelBufferSize,
		backpressure: BackpressureBlock,
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("fan-out option must not be nil")
		}
		if err := opt(f); err != nil {
			return nil, err
		}
	}
	if len(f.branches) == 0 {
		return nil, fmt.Errorf("fan-out %q: at least one branch is required", name)
	}
	return f, nil
}

// Name returns the FanOut identifier.
func (f *FanOut) Name() string {
	return f.name
}

func (f *FanOut) start(ctx context.Context, onErr func(stage string, err error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.started {
		return
	}
	f.stopMu.Lock()
	f.stopCh = make(chan struct{})
	f.stopping = false
	f.stopMu.Unlock()

	f.chans = make([]chan *packet.Packet, len(f.branches))
	for i, branch := range f.branches {
		ch := make(chan *packet.Packet, f.bufSize)
		f.chans[i] = ch
		b := branch
		f.wg.Go(func() {
			for pkt := range ch {
				if err := b.Write(ctx, pkt); err != nil {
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
	f.started = true
}

func (f *FanOut) stop() {
	f.stopMu.Lock()
	if f.stopCh != nil && !f.stopping {
		f.stopping = true
		close(f.stopCh)
	}
	f.stopMu.Unlock()

	f.mu.Lock()
	if !f.started {
		f.mu.Unlock()
		return
	}
	chans := f.chans
	f.chans = nil
	f.started = false
	f.mu.Unlock()

	for _, ch := range chans {
		close(ch)
	}
	f.wg.Wait()
}

// Write dispatches pkt to either the single routed branch or clones of pkt to
// every branch. It must be called while Engine is running.
func (f *FanOut) Write(ctx context.Context, pkt *packet.Packet) error {
	if pkt == nil {
		f.errors.Add(1)
		return fmt.Errorf("fan-out %q: nil packet", f.name)
	}

	f.mu.RLock()
	defer f.mu.RUnlock()

	if !f.started {
		f.errors.Add(1)
		return fmt.Errorf("fan-out %q: not started", f.name)
	}
	chans := f.chans
	stopCh := f.stopCh

	f.packetsIn.Add(1)

	if f.router != nil {
		idx := f.router(pkt)
		if idx < 0 || idx >= len(chans) {
			f.dropped.Add(1)
			return nil
		}
		return f.enqueue(ctx, chans[idx], stopCh, pkt)
	}

	// Broadcast mode: clone for each branch except the last so parallel
	// goroutines never share mutable Payload slices or Meta maps while avoiding
	// an extra allocation on the final branch.
	last := len(chans) - 1
	for i, ch := range chans {
		outPkt := pkt
		if i < last {
			outPkt = pkt.Clone()
		}
		if err := f.enqueue(ctx, ch, stopCh, outPkt); err != nil {
			if rem := last - i; rem > 0 {
				f.dropped.Add(uint64(rem))
			}
			return err
		}
	}
	return nil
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

	select {
	case ch <- pkt:
		f.dispatched.Add(1)
		return nil
	case <-stopCh:
		f.dropped.Add(1)
		return context.Canceled
	case <-ctx.Done():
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

type fanInBinding struct {
	name      string
	inputs    []module.Input
	chainName string
	bufSize   int
}
