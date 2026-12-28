// Package engine defines darkoob's core pipeline interfaces (Input,
// Transformer, Output) and execution graph: sequential Chains, goroutine-backed
// FanOut/FanIn connectors, and lifecycle supervision.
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

	"github.com/mazdakn/darkoob/internal/util"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

// Stats aggregates point-in-time counters across the Engine's Chains, FanOuts,
// Routers, and optional flow Table.
type Stats struct {
	Chains  map[string]ChainStats
	FanOuts map[string]FanOutStats
	Routers map[string]RouterStats
	Flows   *flow.Stats
}

// Config configures an Engine. Zero values apply safe defaults.
type Config struct {
	Logger     *slog.Logger
	BufferSize int
	Flows      *flow.Table
}

type inputBinding struct {
	inputs    []Input
	chainName string
	bufSize   int // >0 for FanIn bindings; 0 for direct Bind
}

func (b inputBinding) isFanIn() bool {
	return b.bufSize > 0
}

type runState struct {
	cancel       context.CancelFunc
	done         chan struct{}
	fatalErr     error
	fatalErrOnce sync.Once
}

type graphInfo struct {
	fanOutLayers [][]*FanOut
	routers      []*Router
	closers      []io.Closer
	reporters    []MetricsReporter
}

// Engine encapsulates darkoob's Chains, Input bindings, FanIn/FanOut goroutine
// boundaries, optional flow tracking, graceful shutdown, and statistics.
type Engine struct {
	logger         *slog.Logger
	defaultBufSize int
	flows          *flow.Table
	capacityLog    util.LogThrottle

	mu            sync.Mutex
	chains        map[string]*Chain
	bindings      []inputBinding
	graph         *graphInfo
	graphErr      error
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
	if e.run != nil {
		return fmt.Errorf("cannot add chain %q while engine is running", c.name)
	}
	if _, exists := e.chains[c.name]; exists {
		return fmt.Errorf("chain %q already exists", c.name)
	}
	e.chains[c.name] = c
	e.graph = nil
	e.graphErr = nil
	e.modulesClosed = false
	return nil
}

// Bind connects one or more Inputs to a registered Chain. A single Input runs
// directly on its own goroutine unless the target Chain enables FanIn; multiple
// Inputs are automatically multiplexed through a goroutine-backed bounded
// channel (Fan-In).
func (e *Engine) Bind(chainName string, inputs ...Input) error {
	if len(inputs) == 0 {
		return fmt.Errorf("bind %q: at least one input is required", chainName)
	}
	for i, in := range inputs {
		if in == nil {
			return fmt.Errorf("bind %q: input must not be nil", chainName)
		}
		for j := range i {
			if sameModule(inputs[j], in) {
				return fmt.Errorf("bind %q: duplicate input %q", chainName, in.Name())
			}
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.run != nil {
		return fmt.Errorf("cannot bind inputs to %q while engine is running", chainName)
	}
	ch, ok := e.chains[chainName]
	if !ok {
		return fmt.Errorf("chain %q does not exist", chainName)
	}
	for _, in := range inputs {
		if e.hasBoundInputLocked(in) {
			return fmt.Errorf("bind %q: input %q is already bound", chainName, in.Name())
		}
	}
	bufSize := 0
	if len(inputs) > 1 || ch.fanIn {
		bufSize = ch.bufSize
		if bufSize <= 0 {
			bufSize = e.defaultBufSize
		}
	}
	e.bindings = append(e.bindings, inputBinding{
		inputs:    slices.Clone(inputs),
		chainName: chainName,
		bufSize:   bufSize,
	})
	e.graph = nil
	e.graphErr = nil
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

func (e *Engine) hasBoundInputLocked(in Input) bool {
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
	rs, err := e.start(ctx)
	if err != nil {
		return err
	}

	select {
	case <-ctx.Done():
		rs.cancel()
	case <-rs.done:
	}

	<-rs.done
	return rs.fatalErr
}

// Start launches all FanOut workers, FanIn multiplexers, and Input goroutines
// in the background and returns immediately. Call Stop to shut down cleanly.
func (e *Engine) Start(ctx context.Context) error {
	_, err := e.start(ctx)
	return err
}

func (e *Engine) start(ctx context.Context) (*runState, error) {
	e.mu.Lock()
	if e.run != nil {
		e.mu.Unlock()
		return nil, fmt.Errorf("engine is already running")
	}
	if len(e.bindings) == 0 {
		e.mu.Unlock()
		return nil, fmt.Errorf("engine has no bound inputs")
	}
	if e.flows != nil && e.flows.IsClosed() {
		e.mu.Unlock()
		return nil, fmt.Errorf("engine flow table %q is closed", e.flows.Name())
	}

	chains := maps.Clone(e.chains)
	bindings := slices.Clone(e.bindings)

	info, err := e.graphLocked(true)
	if err != nil {
		e.mu.Unlock()
		return nil, err
	}

	runCtx, cancel := context.WithCancel(ctx)
	rs := &runState{
		cancel: cancel,
		done:   make(chan struct{}),
	}

	e.modulesClosed = false
	e.run = rs
	e.mu.Unlock()

	// Start all FanOut worker goroutines before any Input can emit packets.
	for _, layer := range info.fanOutLayers {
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
	for _, b := range bindings {
		e.startBinding(runCtx, rs, chains[b.chainName], b, &inputWG)
	}

	go e.supervise(rs, info, &inputWG, cancelReaper, &reaperWG)
	return rs, nil
}

func (e *Engine) startBinding(runCtx context.Context, rs *runState, chain *Chain, b inputBinding, wg *sync.WaitGroup) {
	if !b.isFanIn() {
		in := b.inputs[0]
		wg.Go(func() {
			err := in.Run(runCtx, func(emitCtx context.Context, pkt *packet.Packet) error {
				if emitCtx == nil {
					emitCtx = runCtx
				}
				e.deliver(emitCtx, chain.Name(), chain, pkt)
				return nil
			})
			e.recordInputExit(runCtx, rs, in.Name(), err)
		})
		return
	}

	ch := make(chan *packet.Packet, b.bufSize)
	stage := fmt.Sprintf("fanin:%s", chain.Name())
	var fiInputWG sync.WaitGroup

	wg.Go(func() {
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
			e.recordInputExit(runCtx, rs, in.Name(), err)
		})
	}

	wg.Go(func() {
		fiInputWG.Wait()
		close(ch)
	})
}

// supervise coordinates ordered, panic-free teardown once all inputs exit
// (either naturally, on fatal error, or after ctx cancellation).
func (e *Engine) supervise(rs *runState, info *graphInfo, inputWG *sync.WaitGroup, cancelReaper context.CancelFunc, reaperWG *sync.WaitGroup) {
	defer rs.cancel()
	inputWG.Wait()

	// Stop FanOuts shallowest-to-deepest so no producer can send to a closed
	// downstream channel.
	for _, layer := range info.fanOutLayers {
		for _, fo := range layer {
			fo.stop()
		}
	}

	cancelReaper()
	reaperWG.Wait()

	_ = e.closeModules(info.closers, true)

	e.mu.Lock()
	e.run = nil
	e.modulesClosed = true
	e.mu.Unlock()
	close(rs.done)
}

func (e *Engine) closeModules(closers []io.Closer, logWarnings bool) error {
	var firstErr error
	record := func(label string, err error) {
		if err == nil || isCtxDone(err) {
			return
		}
		if logWarnings {
			e.logger.Warn("error closing "+label, "err", err)
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	for _, c := range closers {
		record("module", c.Close())
	}
	if e.flows != nil {
		record("flow table", e.flows.Close())
	}
	return firstErr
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
	info, _ := e.graphLocked(false)
	e.mu.Unlock()

	return e.closeModules(info.closers, false)
}

// Stats returns a snapshot of counters for every registered Chain, FanOut, and
// Router.
func (e *Engine) Stats() Stats {
	e.mu.Lock()
	chains := maps.Clone(e.chains)
	info, _ := e.graphLocked(false)
	e.mu.Unlock()

	stats := Stats{
		Chains:  make(map[string]ChainStats, len(chains)),
		FanOuts: make(map[string]FanOutStats),
		Routers: make(map[string]RouterStats, len(info.routers)),
	}
	for name, c := range chains {
		stats.Chains[name] = c.Stats()
	}
	for _, layer := range info.fanOutLayers {
		for _, fo := range layer {
			stats.FanOuts[fo.Name()] = fo.Stats()
		}
	}
	for _, rt := range info.routers {
		stats.Routers[rt.Name()] = rt.Stats()
	}
	if e.flows != nil {
		fs := e.flows.Stats()
		stats.Flows = &fs
	}
	return stats
}

// Metrics collects point-in-time Prometheus/OpenMetrics samples across all
// Chains, FanOuts, the optional flow Table, and any reachable module
// implementing MetricsReporter.
func (e *Engine) Metrics() []Metric {
	e.mu.Lock()
	info, _ := e.graphLocked(false)
	e.mu.Unlock()

	var out []Metric
	for _, rep := range info.reporters {
		out = append(out, rep.Metrics()...)
	}

	if e.flows != nil {
		fs := e.flows.Stats()
		out = append(out,
			Metric{Name: "darkoob_flows_active", Help: "Current number of active tracked flows.", Type: "gauge", Value: float64(fs.Active)},
			Metric{Name: "darkoob_flows_created_total", Help: "Total flows created.", Type: "counter", Value: float64(fs.Created)},
			Metric{Name: "darkoob_flows_expired_total", Help: "Total flows expired or removed.", Type: "counter", Value: float64(fs.Expired)},
			Metric{Name: "darkoob_flows_denied_total", Help: "Total prospective flows denied by on_create hooks.", Type: "counter", Value: float64(fs.Denied)},
			Metric{Name: "darkoob_flows_rejected_total", Help: "Total prospective flows rejected due to max_flows capacity.", Type: "counter", Value: float64(fs.Rejected)},
		)
	}
	return out
}

func (e *Engine) graphLocked(checkCycles bool) (*graphInfo, error) {
	if e.graph == nil {
		e.graph, e.graphErr = inspectGraph(e.chains, e.bindings)
	}
	if checkCycles && e.graphErr != nil {
		return nil, e.graphErr
	}
	return e.graph, nil
}

func (e *Engine) deliver(ctx context.Context, stage string, chain *Chain, pkt *packet.Packet) {
	if pkt != nil && pkt.EOF {
		e.attachFlowLookup(chain, pkt)
		if writeErr := chain.WriteControl(ctx, pkt); writeErr != nil && !isCtxDone(writeErr) {
			e.handleError(stage, writeErr)
		}
		return
	}
	if !e.trackPacket(ctx, chain, pkt) {
		return
	}
	if writeErr := chain.Write(ctx, pkt); writeErr != nil && !isCtxDone(writeErr) {
		e.handleError(stage, writeErr)
	}
}

func (e *Engine) attachFlowLookup(chain *Chain, pkt *packet.Packet) {
	if e.flows == nil || !chain.TracksFlows() || pkt.Flow != nil {
		return
	}
	if f, dir, ok := e.flows.Lookup(flow.Tuple{
		Proto: pkt.Proto,
		Src:   pkt.Src,
		Dst:   pkt.Dst,
	}); ok {
		pkt.Flow = f
		pkt.Direction = dir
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

func (e *Engine) recordInputExit(runCtx context.Context, rs *runState, name string, err error) {
	if err == nil || isCtxDone(err) || runCtx.Err() != nil {
		return
	}
	rs.fatalErrOnce.Do(func() {
		rs.fatalErr = fmt.Errorf("input %q: %w", name, err)
		rs.cancel()
	})
}

func isCapacityErr(err error) bool {
	if errors.Is(err, flow.ErrMaxFlows) {
		return true
	}
	var ce interface{ CapacityLimit() bool }
	return errors.As(err, &ce) && ce.CapacityLimit()
}

func (e *Engine) handleError(stage string, err error) {
	if isCapacityErr(err) {
		if ok, suppressed := e.capacityLog.Allow(); ok {
			e.logger.Warn("pipeline capacity limit reached", "stage", stage, "suppressed", suppressed, "err", err)
		}
		return
	}
	e.logger.Error("pipeline error", "stage", stage, "err", err)
}

// inspectGraph walks the registered pipeline DAG once to detect cycles, group
// reachable FanOuts by maximum depth (shallowest first for safe ordered
// teardown), and collect deduplicated io.Closer and MetricsReporter
// instances.
func inspectGraph(chains map[string]*Chain, bindings []inputBinding) (*graphInfo, error) {
	nodeDepth := make(map[any]int)
	seen := make(map[any]bool)
	info := &graphInfo{}
	var cycleErr error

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
			info.closers = append(info.closers, c)
		}
		if r, ok := v.(MetricsReporter); ok {
			info.reporters = append(info.reporters, r)
		}
	}

	for _, b := range bindings {
		for _, in := range b.inputs {
			inspectModule(in)
		}
	}

	visiting := make(map[any]bool)
	var walk func(out Output, depth int)
	walk = func(out Output, depth int) {
		if out == nil {
			return
		}
		inspectModule(out)

		switch out.(type) {
		case *Chain, *FanOut, *Router:
		default:
			return
		}

		if visiting[out] {
			if cycleErr == nil {
				cycleErr = fmt.Errorf("cycle detected in engine graph at %q", out.Name())
			}
			return
		}
		if cur, ok := nodeDepth[out]; ok && depth <= cur {
			return
		}

		visiting[out] = true
		defer delete(visiting, out)
		nodeDepth[out] = depth

		switch v := out.(type) {
		case *Chain:
			for _, t := range v.transformers {
				inspectModule(t)
			}
			walk(v.output, depth)
		case *FanOut:
			for _, b := range v.branches {
				walk(b, depth+1)
			}
		case *Router:
			for _, b := range v.branches {
				walk(b, depth)
			}
		}
	}

	for _, name := range slices.Sorted(maps.Keys(chains)) {
		walk(chains[name], 0)
	}

	maxDepth := -1
	for node, d := range nodeDepth {
		switch n := node.(type) {
		case *FanOut:
			if d > maxDepth {
				maxDepth = d
			}
		case *Router:
			info.routers = append(info.routers, n)
		}
	}
	if maxDepth >= 0 {
		info.fanOutLayers = make([][]*FanOut, maxDepth+1)
		for node, d := range nodeDepth {
			if fo, ok := node.(*FanOut); ok {
				info.fanOutLayers[d] = append(info.fanOutLayers[d], fo)
			}
		}
	}
	return info, cycleErr
}
