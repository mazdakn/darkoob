// Package engine encapsulates darkoob's execution graph: sequential Chains,
// goroutine-backed FanOut/FanIn connectors, and lifecycle supervision.
package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"sync"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
)

// Stats aggregates point-in-time counters across the Engine's Chains, FanOuts,
// and optional flow Table.
type Stats struct {
	Chains  map[string]ChainStats
	FanOuts map[string]FanOutStats
	Flows   *flow.Stats
}

// Option configures an Engine.
type Option func(*Engine)

// WithLogger sets the structured logger used by the Engine.
func WithLogger(logger *slog.Logger) Option {
	return func(e *Engine) {
		if logger != nil {
			e.logger = logger
		}
	}
}

// WithBufferSize sets the default channel buffer size for FanIn bindings when
// a binding specifies bufSize <= 0.
func WithBufferSize(n int) Option {
	return func(e *Engine) {
		if n > 0 {
			e.defaultBufSize = n
		}
	}
}

// WithFlowTable attaches a pipeline-wide flow Table to the Engine. When set,
// Engine manages the table's idle-reaper lifecycle, tracks packets entering
// bound Chains (unless a Chain disables tracking via WithFlowTracking(false)),
// and closes the table during shutdown.
func WithFlowTable(tbl *flow.Table) Option {
	return func(e *Engine) {
		e.flows = tbl
	}
}

type inputBinding struct {
	input     module.Input
	chainName string
}

type runState struct {
	cancel       context.CancelFunc
	done         chan struct{}
	fatalErrMu   sync.Mutex
	fatalErr     error
	fatalErrOnce sync.Once
}

func (r *runState) fatalError() error {
	r.fatalErrMu.Lock()
	defer r.fatalErrMu.Unlock()
	return r.fatalErr
}

// Engine encapsulates darkoob's Chains, Input bindings, FanIn/FanOut goroutine
// boundaries, optional flow tracking, graceful shutdown, and statistics.
type Engine struct {
	logger         *slog.Logger
	defaultBufSize int
	flows          *flow.Table

	mu       sync.Mutex
	chains   map[string]*Chain
	bindings []inputBinding
	fanIns   []fanInBinding
	running  bool
	run      *runState
}

// New creates a new Engine with the supplied options.
func New(opts ...Option) *Engine {
	e := &Engine{
		logger:         slog.Default(),
		defaultBufSize: defaultChannelBufferSize,
		chains:         make(map[string]*Chain),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	return e
}

// FlowTable returns the Engine's attached flow Table, or nil if flow tracking is
// not enabled.
func (e *Engine) FlowTable() *flow.Table {
	return e.flows
}

// AddChain registers a named Chain with the Engine. Chain names must be unique.
func (e *Engine) AddChain(c *Chain) error {
	if c == nil {
		return fmt.Errorf("chain must not be nil")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running {
		return fmt.Errorf("cannot add chain %q while engine is running", c.name)
	}
	if _, exists := e.chains[c.name]; exists {
		return fmt.Errorf("chain %q already exists", c.name)
	}
	e.chains[c.name] = c
	return nil
}

// Bind connects an Input directly to a registered Chain. Packets emitted by in
// are evaluated sequentially inside the Chain on in's goroutine (no extra
// channel hop).
func (e *Engine) Bind(in module.Input, chainName string) error {
	if in == nil {
		return fmt.Errorf("input must not be nil")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running {
		return fmt.Errorf("cannot bind input %q while engine is running", in.Name())
	}
	if _, ok := e.chains[chainName]; !ok {
		return fmt.Errorf("chain %q does not exist", chainName)
	}
	if e.hasBoundInputLocked(in) {
		return fmt.Errorf("input %q is already bound", in.Name())
	}
	e.bindings = append(e.bindings, inputBinding{input: in, chainName: chainName})
	return nil
}

// BindFanIn connects multiple Inputs to a single registered Chain via a
// goroutine-backed bounded channel (Fan-In). If bufSize <= 0, the Engine's
// default buffer size is used.
func (e *Engine) BindFanIn(name string, inputs []module.Input, chainName string, bufSize int) error {
	if name == "" {
		return fmt.Errorf("fan-in name must not be empty")
	}
	if len(inputs) == 0 {
		return fmt.Errorf("fan-in %q: at least one input is required", name)
	}
	for i, in := range inputs {
		if in == nil {
			return fmt.Errorf("fan-in %q: input must not be nil", name)
		}
		for j := range i {
			if sameModule(inputs[j], in) {
				return fmt.Errorf("fan-in %q: duplicate input %q", name, in.Name())
			}
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running {
		return fmt.Errorf("cannot bind fan-in %q while engine is running", name)
	}
	for _, existing := range e.fanIns {
		if existing.name == name {
			return fmt.Errorf("fan-in %q already exists", name)
		}
	}
	if _, ok := e.chains[chainName]; !ok {
		return fmt.Errorf("chain %q does not exist", chainName)
	}
	for _, in := range inputs {
		if e.hasBoundInputLocked(in) {
			return fmt.Errorf("fan-in %q: input %q is already bound", name, in.Name())
		}
	}
	if bufSize <= 0 {
		bufSize = e.defaultBufSize
	}
	e.fanIns = append(e.fanIns, fanInBinding{
		name:      name,
		inputs:    slices.Clone(inputs),
		chainName: chainName,
		bufSize:   bufSize,
	})
	return nil
}

func sameModule(a, b any) bool {
	if a == nil || b == nil {
		return a == b
	}
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	if ta != tb || !ta.Comparable() {
		return false
	}
	return a == b
}

func (e *Engine) hasBoundInputLocked(in module.Input) bool {
	for _, b := range e.bindings {
		if sameModule(b.input, in) {
			return true
		}
	}
	for _, fi := range e.fanIns {
		for _, existing := range fi.inputs {
			if sameModule(existing, in) {
				return true
			}
		}
	}
	return false
}

// Run starts the Engine and blocks until ctx is canceled or an Input returns a
// fatal error. It performs a clean shutdown before returning.
func (e *Engine) Run(ctx context.Context) error {
	if err := e.Start(ctx); err != nil {
		return err
	}

	e.mu.Lock()
	rs := e.run
	e.mu.Unlock()

	select {
	case <-ctx.Done():
	case <-rs.done:
	}

	stopErr := e.Stop(context.Background())

	if fatal := rs.fatalError(); fatal != nil {
		return fatal
	}
	return stopErr
}

// Start launches all FanOut workers, FanIn multiplexers, and Input goroutines
// in the background and returns immediately. Call Stop to shut down cleanly.
func (e *Engine) Start(ctx context.Context) error {
	e.mu.Lock()
	if e.running {
		e.mu.Unlock()
		return fmt.Errorf("engine is already running")
	}
	if len(e.bindings) == 0 && len(e.fanIns) == 0 {
		e.mu.Unlock()
		return fmt.Errorf("engine has no bound inputs")
	}
	if e.flows != nil && e.flows.IsClosed() {
		e.mu.Unlock()
		return fmt.Errorf("engine flow table %q is closed", e.flows.Name())
	}
	if err := detectGraphCycles(e.chains); err != nil {
		e.mu.Unlock()
		return err
	}

	runCtx, cancel := context.WithCancel(ctx)
	rs := &runState{
		cancel: cancel,
		done:   make(chan struct{}),
	}

	e.running = true
	e.run = rs

	chains := maps.Clone(e.chains)
	bindings := slices.Clone(e.bindings)
	fanIns := slices.Clone(e.fanIns)
	e.mu.Unlock()

	fanOutLayers := collectFanOutLayers(chains)
	closers := collectClosers(chains, bindings, fanIns)

	// Start all FanOut worker goroutines before any Input can emit packets.
	for _, layer := range fanOutLayers {
		for _, fo := range layer {
			fo.start(runCtx, e.handleError)
		}
	}

	var reaperWG sync.WaitGroup
	reaperCtx, cancelReaper := context.WithCancel(runCtx)
	if e.flows != nil {
		reaperWG.Go(func() {
			e.flows.RunReaper(reaperCtx)
		})
	}

	var inputWG sync.WaitGroup
	var fanInWG sync.WaitGroup

	// Start direct Input -> Chain goroutines (sequential evaluation per Input).
	for _, b := range bindings {
		in := b.input
		chain := chains[b.chainName]
		inputWG.Go(func() {
			err := in.Run(runCtx, func(emitCtx context.Context, pkt *packet.Packet) error {
				if emitCtx == nil {
					emitCtx = runCtx
				}
				if !e.trackPacket(emitCtx, chain, pkt) {
					return nil
				}
				if writeErr := chain.Write(emitCtx, pkt); writeErr != nil {
					if !isCtxDone(writeErr) {
						e.handleError(chain.Name(), writeErr)
					}
				}
				return nil
			})
			e.recordInputExit(rs, in.Name(), err, runCtx)
		})
	}

	// Start FanIn bindings: each Input runs in its own goroutine feeding a
	// shared bounded channel consumed by a dedicated worker feeding the Chain.
	type fanInHandle struct {
		ch      chan *packet.Packet
		inputWG *sync.WaitGroup
	}
	fanInHandles := make([]fanInHandle, 0, len(fanIns))
	for _, fi := range fanIns {
		ch := make(chan *packet.Packet, fi.bufSize)
		chain := chains[fi.chainName]
		fiName := fi.name
		fiInputWG := &sync.WaitGroup{}

		fanInWG.Go(func() {
			for pkt := range ch {
				if !e.trackPacket(runCtx, chain, pkt) {
					continue
				}
				if writeErr := chain.Write(runCtx, pkt); writeErr != nil {
					if !isCtxDone(writeErr) {
						e.handleError(fmt.Sprintf("fanin:%s->%s", fiName, chain.Name()), writeErr)
					}
				}
			}
		})

		for _, input := range fi.inputs {
			in := input
			fiInputWG.Go(func() {
				err := in.Run(runCtx, func(emitCtx context.Context, pkt *packet.Packet) error {
					if emitCtx == nil {
						emitCtx = runCtx
					}
					select {
					case ch <- pkt:
						return nil
					case <-emitCtx.Done():
						return emitCtx.Err()
					case <-runCtx.Done():
						return runCtx.Err()
					}
				})
				e.recordInputExit(rs, in.Name(), err, runCtx)
			})
		}

		fanInHandles = append(fanInHandles, fanInHandle{ch: ch, inputWG: fiInputWG})
	}

	// Supervisor goroutine coordinates ordered, panic-free teardown once all
	// inputs exit (either naturally, on fatal error, or after ctx cancellation).
	go func() {
		defer cancel()
		inputWG.Wait()
		for _, h := range fanInHandles {
			h.inputWG.Wait()
			close(h.ch)
		}
		fanInWG.Wait()

		// Stop FanOuts shallowest-to-deepest so no producer can send to a closed
		// downstream channel.
		for _, layer := range fanOutLayers {
			for _, fo := range layer {
				fo.stop()
			}
		}

		cancelReaper()
		reaperWG.Wait()

		for _, c := range closers {
			if err := c.Close(); err != nil && !isCtxDone(err) {
				e.logger.Warn("error closing module", "err", err)
			}
		}
		if e.flows != nil {
			if err := e.flows.Close(); err != nil && !isCtxDone(err) {
				e.logger.Warn("error closing flow table", "err", err)
			}
		}

		e.mu.Lock()
		e.running = false
		e.mu.Unlock()
		close(rs.done)
	}()

	return nil
}

// Stop cancels the running Engine and waits until all goroutines and modules
// have shut down, or until ctx expires. Stop is safe to call multiple times.
func (e *Engine) Stop(ctx context.Context) error {
	e.mu.Lock()
	rs := e.run
	e.mu.Unlock()

	if rs == nil {
		return nil
	}

	rs.cancel()

	select {
	case <-rs.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Stats returns a snapshot of counters for every registered Chain and FanOut.
func (e *Engine) Stats() Stats {
	e.mu.Lock()
	chains := maps.Clone(e.chains)
	e.mu.Unlock()

	stats := Stats{
		Chains:  make(map[string]ChainStats, len(chains)),
		FanOuts: make(map[string]FanOutStats),
	}
	for name, c := range chains {
		stats.Chains[name] = c.Stats()
	}
	for _, layer := range collectFanOutLayers(chains) {
		for _, fo := range layer {
			stats.FanOuts[fo.Name()] = fo.Stats()
		}
	}
	if e.flows != nil {
		fs := e.flows.Stats()
		stats.Flows = &fs
	}
	return stats
}

func (e *Engine) trackPacket(ctx context.Context, chain *Chain, pkt *packet.Packet) bool {
	if e.flows == nil || !chain.TracksFlows() || pkt == nil || pkt.Flow != nil {
		return true
	}
	byteCount := int(pkt.Size)
	if byteCount == 0 {
		byteCount = len(pkt.Payload)
	}
	f, dir, allowed, err := e.flows.Track(ctx, flow.Tuple{
		Proto: pkt.Proto,
		Src:   pkt.Src,
		Dst:   pkt.Dst,
	}, byteCount, pkt.Payload)
	if err != nil {
		if !isCtxDone(err) {
			e.handleError("flows", err)
		}
		return false
	}
	if !allowed {
		return false
	}
	pkt.Flow = f
	pkt.Direction = dir
	return true
}

func isCtxDone(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func (e *Engine) recordInputExit(rs *runState, name string, err error, runCtx context.Context) {
	if err == nil || isCtxDone(err) || runCtx.Err() != nil {
		return
	}
	rs.fatalErrOnce.Do(func() {
		rs.fatalErrMu.Lock()
		rs.fatalErr = fmt.Errorf("input %q: %w", name, err)
		rs.fatalErrMu.Unlock()
		rs.cancel()
	})
}

func (e *Engine) handleError(stage string, err error) {
	e.logger.Error("pipeline error", "stage", stage, "err", err)
}

func detectGraphCycles(chains map[string]*Chain) error {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[any]int)

	var dfs func(out module.Output) error
	dfs = func(out module.Output) error {
		if out == nil {
			return nil
		}
		if !reflect.TypeOf(out).Comparable() {
			return nil
		}
		switch state[out] {
		case visiting:
			return fmt.Errorf("cycle detected in engine graph at %q", out.Name())
		case visited:
			return nil
		}
		state[out] = visiting
		switch v := out.(type) {
		case *Chain:
			_, next := v.snapshot()
			if err := dfs(next); err != nil {
				return err
			}
		case *FanOut:
			for _, b := range v.branches {
				if err := dfs(b); err != nil {
					return err
				}
			}
		}
		state[out] = visited
		return nil
	}

	for _, name := range slices.Sorted(maps.Keys(chains)) {
		if err := dfs(chains[name]); err != nil {
			return err
		}
	}
	return nil
}

// collectFanOutLayers discovers every FanOut reachable from registered chains
// and groups them by depth (shallowest first) for safe ordered teardown.
func collectFanOutLayers(chains map[string]*Chain) [][]*FanOut {
	depthByFO := make(map[*FanOut]int)
	depthByChain := make(map[*Chain]int)
	var walkOutput func(out module.Output, depth int, visiting map[any]bool)
	walkOutput = func(out module.Output, depth int, visiting map[any]bool) {
		if out == nil {
			return
		}
		comparable := reflect.TypeOf(out).Comparable()
		if comparable {
			if visiting[out] {
				return
			}
			visiting[out] = true
			defer delete(visiting, out)
		}

		switch v := out.(type) {
		case *Chain:
			if cur, ok := depthByChain[v]; ok && depth <= cur {
				return
			}
			depthByChain[v] = depth
			_, next := v.snapshot()
			walkOutput(next, depth, visiting)
		case *FanOut:
			if cur, ok := depthByFO[v]; ok && depth <= cur {
				return
			}
			depthByFO[v] = depth
			for _, b := range v.branches {
				walkOutput(b, depth+1, visiting)
			}
		}
	}

	for _, c := range chains {
		walkOutput(c, 0, make(map[any]bool))
	}

	if len(depthByFO) == 0 {
		return nil
	}

	maxDepth := 0
	for _, d := range depthByFO {
		if d > maxDepth {
			maxDepth = d
		}
	}
	layers := make([][]*FanOut, maxDepth+1)
	for fo, d := range depthByFO {
		layers[d] = append(layers[d], fo)
	}
	return layers
}

// collectClosers returns a deduplicated list of all modules implementing
// io.Closer across registered inputs, transformers, and outputs.
func collectClosers(chains map[string]*Chain, bindings []inputBinding, fanIns []fanInBinding) []io.Closer {
	seen := make(map[any]bool)
	var closers []io.Closer

	markSeen := func(v any) bool {
		if v == nil {
			return true
		}
		if reflect.TypeOf(v).Comparable() {
			if seen[v] {
				return true
			}
			seen[v] = true
		}
		return false
	}

	add := func(v any) {
		if markSeen(v) {
			return
		}
		if c, ok := v.(io.Closer); ok {
			closers = append(closers, c)
		}
	}

	for _, b := range bindings {
		add(b.input)
	}
	for _, fi := range fanIns {
		for _, in := range fi.inputs {
			add(in)
		}
	}

	var walkOutput func(out module.Output)
	walkOutput = func(out module.Output) {
		if markSeen(out) {
			return
		}
		if c, ok := out.(io.Closer); ok {
			closers = append(closers, c)
		}
		switch v := out.(type) {
		case *Chain:
			ts, next := v.snapshot()
			for _, t := range ts {
				add(t)
			}
			walkOutput(next)
		case *FanOut:
			for _, b := range v.branches {
				walkOutput(b)
			}
		}
	}
	for _, c := range chains {
		walkOutput(c)
	}
	return closers
}
