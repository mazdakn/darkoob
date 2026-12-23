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
	"github.com/mazdakn/darkoob/net/proto"
)

// Stats aggregates point-in-time counters across the Engine's Chains, FanOuts,
// and optional flow Table.
type Stats struct {
	Chains  map[string]ChainStats
	FanOuts map[string]FanOutStats
	Flows   *flow.Stats
}

// Config configures an Engine. Zero values apply safe defaults.
type Config struct {
	Logger     *slog.Logger
	BufferSize int
	Flows      *flow.Table
}

type inputBinding struct {
	name      string // non-empty for FanIn bindings
	inputs    []module.Input
	chainName string
	bufSize   int // >0 for FanIn bindings; 0 for direct Bind
}

func (b inputBinding) isFanIn() bool {
	return b.bufSize > 0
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

	mu            sync.Mutex
	chains        map[string]*Chain
	bindings      []inputBinding
	running       bool
	modulesClosed bool
	run           *runState
}

var _ io.Closer = (*Engine)(nil)

// New creates a new Engine with the supplied configuration.
func New(cfg Config) *Engine {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = defaultChannelBufferSize
	}
	return &Engine{
		logger:         cfg.Logger,
		defaultBufSize: cfg.BufferSize,
		flows:          cfg.Flows,
		chains:         make(map[string]*Chain),
	}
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
	e.modulesClosed = false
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
	e.bindings = append(e.bindings, inputBinding{
		inputs:    []module.Input{in},
		chainName: chainName,
	})
	e.modulesClosed = false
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
	for _, existing := range e.bindings {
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
	e.bindings = append(e.bindings, inputBinding{
		name:      name,
		inputs:    slices.Clone(inputs),
		chainName: chainName,
		bufSize:   bufSize,
	})
	e.modulesClosed = false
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
		for _, existing := range b.inputs {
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
	if len(e.bindings) == 0 {
		e.mu.Unlock()
		return fmt.Errorf("engine has no bound inputs")
	}
	if e.flows != nil && e.flows.IsClosed() {
		e.mu.Unlock()
		return fmt.Errorf("engine flow table %q is closed", e.flows.Name())
	}

	chains := maps.Clone(e.chains)
	bindings := slices.Clone(e.bindings)

	fanOutLayers, closers, _, err := inspectGraph(chains, bindings, false)
	if err != nil {
		e.mu.Unlock()
		return err
	}

	runCtx, cancel := context.WithCancel(ctx)
	rs := &runState{
		cancel: cancel,
		done:   make(chan struct{}),
	}

	e.running = true
	e.modulesClosed = false
	e.run = rs
	e.mu.Unlock()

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

	type fanInHandle struct {
		ch      chan *packet.Packet
		inputWG *sync.WaitGroup
	}
	var fanInHandles []fanInHandle

	// Start direct Input -> Chain goroutines and FanIn multiplexers.
	for _, b := range bindings {
		chain := chains[b.chainName]
		if !b.isFanIn() {
			in := b.inputs[0]
			inputWG.Go(func() {
				err := in.Run(runCtx, func(emitCtx context.Context, pkt *packet.Packet) error {
					if emitCtx == nil {
						emitCtx = runCtx
					}
					e.deliver(emitCtx, chain.Name(), chain, pkt)
					return nil
				})
				e.recordInputExit(rs, in.Name(), err, runCtx)
			})
			continue
		}

		ch := make(chan *packet.Packet, b.bufSize)
		stage := fmt.Sprintf("fanin:%s->%s", b.name, chain.Name())
		fiInputWG := &sync.WaitGroup{}

		fanInWG.Go(func() {
			for pkt := range ch {
				e.deliver(runCtx, stage, chain, pkt)
			}
		})

		for _, input := range b.inputs {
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
		e.modulesClosed = true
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

// Close stops the Engine (if running) and closes every registered io.Closer
// module in the pipeline graph along with the attached flow Table. Safe to
// call multiple times, whether or not Start/Run was ever called.
func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	if err := e.Stop(context.Background()); err != nil {
		return err
	}

	e.mu.Lock()
	if e.modulesClosed {
		e.mu.Unlock()
		return nil
	}
	e.modulesClosed = true
	chains := maps.Clone(e.chains)
	bindings := slices.Clone(e.bindings)
	e.mu.Unlock()

	_, closers, _, _ := inspectGraph(chains, bindings, true)
	var firstErr error
	for _, c := range closers {
		if err := c.Close(); err != nil && !isCtxDone(err) && firstErr == nil {
			firstErr = err
		}
	}
	if e.flows != nil {
		if err := e.flows.Close(); err != nil && !isCtxDone(err) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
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
	fanOutLayers, _, _, _ := inspectGraph(chains, nil, true)
	for _, layer := range fanOutLayers {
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

// Metrics collects point-in-time Prometheus/OpenMetrics samples across all
// Chains, FanOuts, the optional flow Table, and any reachable module
// implementing module.MetricsReporter.
func (e *Engine) Metrics() []module.Metric {
	e.mu.Lock()
	chains := maps.Clone(e.chains)
	bindings := slices.Clone(e.bindings)
	e.mu.Unlock()

	fanOutLayers, _, reporters, _ := inspectGraph(chains, bindings, true)

	var out []module.Metric
	for _, name := range slices.Sorted(maps.Keys(chains)) {
		cs := chains[name].Stats()
		lbl := map[string]string{"chain": name}
		out = append(out,
			module.Metric{Name: "darkoob_chain_packets_in_total", Help: "Total packets entering a chain.", Type: "counter", Labels: lbl, Value: float64(cs.PacketsIn)},
			module.Metric{Name: "darkoob_chain_packets_out_total", Help: "Total packets exiting a chain.", Type: "counter", Labels: lbl, Value: float64(cs.PacketsOut)},
			module.Metric{Name: "darkoob_chain_packets_dropped_total", Help: "Total packets dropped inside a chain.", Type: "counter", Labels: lbl, Value: float64(cs.PacketsDropped)},
			module.Metric{Name: "darkoob_chain_errors_total", Help: "Total processing errors inside a chain.", Type: "counter", Labels: lbl, Value: float64(cs.Errors)},
		)
	}

	fanOuts := make(map[string]FanOutStats)
	for _, layer := range fanOutLayers {
		for _, fo := range layer {
			fanOuts[fo.Name()] = fo.Stats()
		}
	}
	for _, name := range slices.Sorted(maps.Keys(fanOuts)) {
		fs := fanOuts[name]
		lbl := map[string]string{"fanout": name}
		out = append(out,
			module.Metric{Name: "darkoob_fanout_packets_in_total", Help: "Total packets entering a fanout.", Type: "counter", Labels: lbl, Value: float64(fs.PacketsIn)},
			module.Metric{Name: "darkoob_fanout_dispatched_total", Help: "Total branch dispatches from a fanout.", Type: "counter", Labels: lbl, Value: float64(fs.Dispatched)},
			module.Metric{Name: "darkoob_fanout_dropped_total", Help: "Total packets dropped by a fanout.", Type: "counter", Labels: lbl, Value: float64(fs.Dropped)},
			module.Metric{Name: "darkoob_fanout_errors_total", Help: "Total branch write errors in a fanout.", Type: "counter", Labels: lbl, Value: float64(fs.Errors)},
		)
	}

	if e.flows != nil {
		fs := e.flows.Stats()
		out = append(out,
			module.Metric{Name: "darkoob_flows_active", Help: "Current number of active tracked flows.", Type: "gauge", Value: float64(fs.Active)},
			module.Metric{Name: "darkoob_flows_created_total", Help: "Total flows created.", Type: "counter", Value: float64(fs.Created)},
			module.Metric{Name: "darkoob_flows_expired_total", Help: "Total flows expired or removed.", Type: "counter", Value: float64(fs.Expired)},
			module.Metric{Name: "darkoob_flows_denied_total", Help: "Total prospective flows denied by on_create hooks.", Type: "counter", Value: float64(fs.Denied)},
			module.Metric{Name: "darkoob_flows_rejected_total", Help: "Total prospective flows rejected due to max_flows capacity.", Type: "counter", Value: float64(fs.Rejected)},
		)
	}

	for _, rep := range reporters {
		out = append(out, rep.Metrics()...)
	}
	return out
}

func (e *Engine) deliver(ctx context.Context, stage string, chain *Chain, pkt *packet.Packet) {
	if !e.trackPacket(ctx, chain, pkt) {
		return
	}
	if writeErr := chain.Write(ctx, pkt); writeErr != nil && !isCtxDone(writeErr) {
		e.handleError(stage, writeErr)
	}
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
	if f != nil && pkt.Proto == proto.TCP && pkt.TCP != nil && pkt.TCP.Flags.HasAny(packet.TCPFlagFIN|packet.TCPFlagRST) {
		f.SetState(flow.StateClosing)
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

// inspectGraph walks the registered pipeline DAG once to detect cycles, group
// reachable FanOuts by maximum depth (shallowest first for safe ordered
// teardown), and collect deduplicated io.Closer and module.MetricsReporter
// instances.
func inspectGraph(chains map[string]*Chain, bindings []inputBinding, ignoreCycles bool) ([][]*FanOut, []io.Closer, []module.MetricsReporter, error) {
	depthByFO := make(map[*FanOut]int)
	depthByChain := make(map[*Chain]int)
	seen := make(map[any]bool)
	var closers []io.Closer
	var reporters []module.MetricsReporter

	inspectModule := func(v any) {
		if v == nil {
			return
		}
		if reflect.TypeOf(v).Comparable() {
			if seen[v] {
				return
			}
			seen[v] = true
		}
		if c, ok := v.(io.Closer); ok {
			closers = append(closers, c)
		}
		if r, ok := v.(module.MetricsReporter); ok {
			reporters = append(reporters, r)
		}
	}

	for _, b := range bindings {
		for _, in := range b.inputs {
			inspectModule(in)
		}
	}

	visiting := make(map[any]bool)
	var walk func(out module.Output, depth int) error
	walk = func(out module.Output, depth int) error {
		if out == nil {
			return nil
		}
		comparable := reflect.TypeOf(out).Comparable()
		if comparable {
			if visiting[out] {
				if ignoreCycles {
					return nil
				}
				return fmt.Errorf("cycle detected in engine graph at %q", out.Name())
			}
			visiting[out] = true
			defer delete(visiting, out)
		}

		inspectModule(out)

		switch v := out.(type) {
		case *Chain:
			if cur, ok := depthByChain[v]; ok && depth <= cur {
				return nil
			}
			depthByChain[v] = depth
			for _, t := range v.transformers {
				inspectModule(t)
			}
			return walk(v.output, depth)
		case *FanOut:
			if cur, ok := depthByFO[v]; ok && depth <= cur {
				return nil
			}
			depthByFO[v] = depth
			for _, b := range v.branches {
				if err := walk(b, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}

	for _, name := range slices.Sorted(maps.Keys(chains)) {
		if err := walk(chains[name], 0); err != nil {
			return nil, nil, nil, err
		}
	}

	if len(depthByFO) == 0 {
		return nil, closers, reporters, nil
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
	return layers, closers, reporters, nil
}
