package config

import (
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/hook"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/transform/filter"
)

// BuildOption configures how Build compiles a Spec into an Engine.
type BuildOption func(*buildOptions)

type buildOptions struct {
	registry *Registry
}

// WithRegistry sets the module Registry used by Build. When omitted, Build
// uses DefaultRegistry().
func WithRegistry(r *Registry) BuildOption {
	return func(o *buildOptions) {
		if r != nil {
			o.registry = r
		}
	}
}

// BuildResult holds the compiled Engine along with the instantiated reachable
// I/O modules, optional flow Table, and the logger constructed from
// Spec.Engine.LogLevel.
type BuildResult struct {
	Engine  *engine.Engine
	Flows   *flow.Table
	IO      map[string]any
	Logger  *slog.Logger
	closers []io.Closer
}

// Close closes every instantiated module/hook implementing io.Closer. Call this
// if you abandon a BuildResult without running Engine.Run/Start+Stop.
func (r *BuildResult) Close() error {
	if r == nil {
		return nil
	}
	var firstErr error
	if len(r.closers) > 0 {
		for i := len(r.closers) - 1; i >= 0; i-- {
			if err := r.closers[i].Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}
	for _, name := range slices.Sorted(maps.Keys(r.IO)) {
		if c, ok := r.IO[name].(io.Closer); ok {
			if err := c.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// Build validates spec, instantiates only the modules reachable from enabled
// Chains, and wires them into a ready-to-run *engine.Engine. If any step fails,
// all already-instantiated io.Closer modules are closed before returning.
func Build(spec *Spec, opts ...BuildOption) (*BuildResult, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}

	var bo buildOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&bo)
		}
	}
	if bo.registry == nil {
		bo.registry = DefaultRegistry()
	}

	logger, err := NewLogger(spec.Engine.LogLevel)
	if err != nil {
		return nil, err
	}

	b := &builder{
		spec:       spec,
		reg:        bo.registry,
		ctx:        BuildContext{Logger: logger},
		reachable:  spec.Reachable(),
		hookInsts:  make(map[string]hook.Hook),
		ioInsts:    make(map[string]any),
		txInsts:    make(map[string]module.Transformer),
		chainInsts: make(map[string]*engine.Chain),
		foInsts:    make(map[string]*engine.FanOut),
	}

	res, err := b.build()
	if err != nil {
		b.cleanup()
		return nil, err
	}
	return res, nil
}

type builder struct {
	spec      *Spec
	reg       *Registry
	ctx       BuildContext
	reachable ReachableSet

	flows      *flow.Table
	hookInsts  map[string]hook.Hook
	ioInsts    map[string]any
	txInsts    map[string]module.Transformer
	chainInsts map[string]*engine.Chain
	foInsts    map[string]*engine.FanOut
	closers    []io.Closer
}

func (b *builder) trackCloser(v any) {
	if c, ok := v.(io.Closer); ok {
		b.closers = append(b.closers, c)
	}
}

func (b *builder) cleanup() {
	for i := len(b.closers) - 1; i >= 0; i-- {
		_ = b.closers[i].Close()
	}
}

func (b *builder) build() (*BuildResult, error) {
	// 0. Instantiate named Hooks referenced by the flow table (before flow
	// table construction), then build the flow table, then instantiate all
	// remaining reachable named Hooks so they receive ctx.Flows just like
	// inline hooks do.
	flowHookNames := make(map[string]bool)
	if b.spec.Flows.IsEnabled() {
		for _, refs := range b.spec.Flows.Hooks {
			for _, hr := range refs {
				if hr.Ref != "" {
					flowHookNames[hr.Ref] = true
				}
			}
		}
		for _, name := range slices.Sorted(maps.Keys(flowHookNames)) {
			ms := b.spec.Hooks[name]
			h, err := b.instantiateHook(name, ms)
			if err != nil {
				return nil, fmt.Errorf("hook %q (%s): %w", name, ms.Type, err)
			}
			b.hookInsts[name] = h
		}

		tbl, err := b.buildFlowTable(b.spec.Flows)
		if err != nil {
			return nil, fmt.Errorf("flows: %w", err)
		}
		b.flows = tbl
		b.ctx.Flows = tbl
		b.trackCloser(tbl)
	}

	for _, name := range slices.Sorted(maps.Keys(b.reachable.Hooks)) {
		if _, done := b.hookInsts[name]; done {
			continue
		}
		ms := b.spec.Hooks[name]
		h, err := b.instantiateHook(name, ms)
		if err != nil {
			return nil, fmt.Errorf("hook %q (%s): %w", name, ms.Type, err)
		}
		b.hookInsts[name] = h
	}

	// 1. Instantiate reachable I/O modules.
	for _, name := range slices.Sorted(maps.Keys(b.reachable.IO)) {
		ms := b.spec.IO[name]
		factory, ok := b.reg.LookupIO(ms.Type)
		if !ok {
			return nil, fmt.Errorf("io %q: unknown type %q", name, ms.Type)
		}
		modCtx, err := b.buildContextWithHooks(name, ms.Hooks)
		if err != nil {
			return nil, fmt.Errorf("io %q (%s): %w", name, ms.Type, err)
		}
		inst, err := factory(modCtx, name, ms.Config)
		if err != nil {
			return nil, fmt.Errorf("io %q (%s): %w", name, ms.Type, err)
		}
		b.ioInsts[name] = inst
		b.trackCloser(inst)
	}

	// 2. Instantiate reachable named Transformers.
	for _, name := range slices.Sorted(maps.Keys(b.reachable.Transforms)) {
		ms := b.spec.Transforms[name]
		tx, err := b.instantiateTransform(name, ms)
		if err != nil {
			return nil, fmt.Errorf("transform %q (%s): %w", name, ms.Type, err)
		}
		b.txInsts[name] = tx
	}

	// 3. Build reachable Chains and FanOuts lazily bottom-up (DAG order).
	for _, name := range slices.Sorted(maps.Keys(b.reachable.Chains)) {
		if _, err := b.buildChain(name); err != nil {
			return nil, err
		}
	}

	// 4. Construct and wire Engine.
	var engOpts []engine.Option
	engOpts = append(engOpts, engine.WithLogger(b.ctx.Logger))
	if b.flows != nil {
		engOpts = append(engOpts, engine.WithFlowTable(b.flows))
	}
	if b.spec.Engine.DefaultBufferSize > 0 {
		engOpts = append(engOpts, engine.WithBufferSize(b.spec.Engine.DefaultBufferSize))
	}
	eng := engine.New(engOpts...)

	for _, name := range slices.Sorted(maps.Keys(b.reachable.Chains)) {
		ch := b.chainInsts[name]
		if err := eng.AddChain(ch); err != nil {
			return nil, err
		}
	}

	for _, name := range slices.Sorted(maps.Keys(b.reachable.Chains)) {
		cs := b.spec.Chains[name]
		if len(cs.From) == 0 {
			continue
		}
		inputs := make([]module.Input, 0, len(cs.From))
		for _, fromRef := range cs.From {
			in, err := b.resolveInput(fromRef)
			if err != nil {
				return nil, fmt.Errorf("chain %q from %q: %w", name, fromRef.String(), err)
			}
			inputs = append(inputs, in)
		}

		if cs.UsesFanIn() {
			if err := eng.BindFanIn(name+"-fanin", inputs, name, cs.FanInBufferSize); err != nil {
				return nil, err
			}
		} else {
			if err := eng.Bind(inputs[0], name); err != nil {
				return nil, err
			}
		}
	}

	return &BuildResult{
		Engine:  eng,
		Flows:   b.flows,
		IO:      b.ioInsts,
		Logger:  b.ctx.Logger,
		closers: b.closers,
	}, nil
}

func (b *builder) buildFlowTable(fs *FlowSpec) (*flow.Table, error) {
	flowCtx, err := b.buildContextWithHooks("flows", fs.Hooks)
	if err != nil {
		return nil, err
	}
	opts := []flow.Option{
		flow.WithLogger(b.ctx.Logger),
	}
	if fs.MaxFlows > 0 {
		opts = append(opts, flow.WithMaxFlows(fs.MaxFlows))
	}
	parseOpt := func(raw string, fn func(time.Duration) flow.Option) error {
		if raw == "" {
			return nil
		}
		d, err := time.ParseDuration(raw)
		if err != nil {
			return err
		}
		opts = append(opts, fn(d))
		return nil
	}
	if err := parseOpt(fs.DefaultTimeout, flow.WithDefaultTimeout); err != nil {
		return nil, fmt.Errorf("default_timeout: %w", err)
	}
	if err := parseOpt(fs.UDPTimeout, flow.WithUDPTimeout); err != nil {
		return nil, fmt.Errorf("udp_timeout: %w", err)
	}
	if err := parseOpt(fs.TCPTimeout, flow.WithTCPTimeout); err != nil {
		return nil, fmt.Errorf("tcp_timeout: %w", err)
	}
	if err := parseOpt(fs.ICMPTimeout, flow.WithICMPTimeout); err != nil {
		return nil, fmt.Errorf("icmp_timeout: %w", err)
	}
	if err := parseOpt(fs.ClosingTimeout, flow.WithClosingTimeout); err != nil {
		return nil, fmt.Errorf("closing_timeout: %w", err)
	}
	opts = appendHooks(opts, flowCtx.Hooks, flow.WithHook)
	return flow.NewTable(opts...)
}

func (b *builder) instantiateHook(name string, ms ModuleSpec) (hook.Hook, error) {
	factory, ok := b.reg.LookupHook(ms.Type)
	if !ok {
		return nil, fmt.Errorf("unknown hook type %q", ms.Type)
	}
	caps, hasCaps, err := parseHookCaps(ms.Config)
	if err != nil {
		return nil, err
	}
	cfg := ms.Config
	if hasCaps {
		cfg = maps.Clone(ms.Config)
		delete(cfg, "caps")
	}
	h, err := factory(b.ctx, name, cfg)
	if err != nil {
		return nil, err
	}
	b.trackCloser(h)
	if hasCaps {
		h = hook.Restrict(h, caps)
	}
	return h, nil
}

func (b *builder) buildContextWithHooks(ownerName string, hookRefs map[string][]ModuleRef) (BuildContext, error) {
	ctx := b.ctx
	if len(hookRefs) == 0 {
		return ctx, nil
	}
	resolved := make(map[string][]hook.Hook, len(hookRefs))
	for _, event := range slices.Sorted(maps.Keys(hookRefs)) {
		refs := hookRefs[event]
		list := make([]hook.Hook, 0, len(refs))
		for i, hr := range refs {
			if hr.Ref != "" {
				h, ok := b.hookInsts[hr.Ref]
				if !ok {
					return BuildContext{}, fmt.Errorf("hooks[%q][%d]: unknown hook %q", event, i, hr.Ref)
				}
				list = append(list, h)
				continue
			}
			inlineName := fmt.Sprintf("%s-hook-%s-%d", ownerName, event, i)
			h, err := b.instantiateHook(inlineName, *hr.Inline)
			if err != nil {
				return BuildContext{}, fmt.Errorf("hooks[%q][%d] (%s): %w", event, i, hr.Inline.Type, err)
			}
			list = append(list, h)
		}
		if len(list) > 0 {
			resolved[event] = list
		}
	}
	if len(resolved) > 0 {
		ctx.Hooks = resolved
	}
	return ctx, nil
}

func (b *builder) instantiateTransform(name string, ms ModuleSpec) (module.Transformer, error) {
	factory, ok := b.reg.LookupTransform(ms.Type)
	if !ok {
		return nil, fmt.Errorf("unknown transform type %q", ms.Type)
	}
	modCtx, err := b.buildContextWithHooks(name, ms.Hooks)
	if err != nil {
		return nil, err
	}
	tx, err := factory(modCtx, name, ms.Config)
	if err != nil {
		return nil, err
	}
	b.trackCloser(tx)
	return tx, nil
}

func (b *builder) buildChain(name string) (*engine.Chain, error) {
	if existing, ok := b.chainInsts[name]; ok {
		return existing, nil
	}

	cs := b.spec.Chains[name]
	var opts []engine.ChainOption

	if len(cs.Transforms) > 0 {
		txs := make([]module.Transformer, 0, len(cs.Transforms))
		for i, tr := range cs.Transforms {
			if tr.Ref != "" {
				txs = append(txs, b.txInsts[tr.Ref])
				continue
			}
			inlineName := fmt.Sprintf("%s-transform-%d", name, i)
			tx, err := b.instantiateTransform(inlineName, *tr.Inline)
			if err != nil {
				return nil, fmt.Errorf("chain %q inline transforms[%d] (%s): %w", name, i, tr.Inline.Type, err)
			}
			txs = append(txs, tx)
		}
		opts = append(opts, engine.WithTransformers(txs...))
	}

	if cs.To != nil {
		out, err := b.resolveOutput(*cs.To)
		if err != nil {
			return nil, fmt.Errorf("chain %q output %q: %w", name, cs.To.String(), err)
		}
		opts = append(opts, engine.WithOutput(out))
	}
	if !cs.TracksFlows() {
		opts = append(opts, engine.WithFlowTracking(false))
	}

	ch, err := engine.NewChain(name, opts...)
	if err != nil {
		return nil, err
	}
	b.chainInsts[name] = ch
	return ch, nil
}

func (b *builder) buildFanOut(name string) (*engine.FanOut, error) {
	if existing, ok := b.foInsts[name]; ok {
		return existing, nil
	}

	fs := b.spec.FanOuts[name]
	var opts []engine.FanOutOption

	bufSize := fs.BufferSize
	if bufSize <= 0 && b.spec.Engine.DefaultBufferSize > 0 {
		bufSize = b.spec.Engine.DefaultBufferSize
	}
	if bufSize > 0 {
		opts = append(opts, engine.WithFanOutBufferSize(bufSize))
	}

	switch fs.EffectiveBackpressure() {
	case BackpressureBlock:
		opts = append(opts, engine.WithBackpressure(engine.BackpressureBlock))
	case BackpressureDropNewest:
		opts = append(opts, engine.WithBackpressure(engine.BackpressureDropNewest))
	}

	switch fs.EffectiveMode() {
	case FanOutModeBroadcast:
		branches := make([]module.Output, 0, len(fs.Branches))
		for _, br := range fs.Branches {
			out, err := b.resolveOutput(br)
			if err != nil {
				return nil, fmt.Errorf("fanout %q branch %q: %w", name, br.String(), err)
			}
			branches = append(branches, out)
		}
		opts = append(opts, engine.WithBranches(branches...))

	case FanOutModeRoute:
		branches, router, err := b.buildRoutedFanOut(name, fs)
		if err != nil {
			return nil, err
		}
		opts = append(opts, engine.WithBranches(branches...), engine.WithRouter(router))
	}

	fo, err := engine.NewFanOut(name, opts...)
	if err != nil {
		return nil, err
	}
	b.foInsts[name] = fo
	return fo, nil
}

func (b *builder) buildRoutedFanOut(name string, fs FanOutSpec) ([]module.Output, engine.RouteFunc, error) {
	// Deduplicate identical destination EndpointRefs so multiple routes targeting
	// the same branch share one worker goroutine and channel.
	var branches []module.Output
	branchIdx := make(map[string]int)

	internBranch := func(ref EndpointRef) (int, error) {
		key := ref.String()
		if idx, ok := branchIdx[key]; ok {
			return idx, nil
		}
		out, err := b.resolveOutput(ref)
		if err != nil {
			return -1, err
		}
		idx := len(branches)
		branches = append(branches, out)
		branchIdx[key] = idx
		return idx, nil
	}

	type compiledRoute struct {
		rule *filter.Rule
		idx  int
	}
	compiled := make([]compiledRoute, 0, len(fs.Routes))
	for i, rt := range fs.Routes {
		rule, err := buildRouteMatcher(rt.Match)
		if err != nil {
			return nil, nil, fmt.Errorf("fanout %q route[%d]: %w", name, i, err)
		}
		idx, err := internBranch(rt.To)
		if err != nil {
			return nil, nil, fmt.Errorf("fanout %q route[%d] target %q: %w", name, i, rt.To.String(), err)
		}
		compiled = append(compiled, compiledRoute{rule: rule, idx: idx})
	}

	defaultIdx := -1
	if fs.Default != nil {
		var err error
		defaultIdx, err = internBranch(*fs.Default)
		if err != nil {
			return nil, nil, fmt.Errorf("fanout %q default %q: %w", name, fs.Default.String(), err)
		}
	}

	router := func(pkt *packet.Packet) int {
		for _, cr := range compiled {
			if cr.rule.Match(pkt) {
				return cr.idx
			}
		}
		return defaultIdx
	}

	return branches, router, nil
}

func (b *builder) resolveInput(ref EndpointRef) (module.Input, error) {
	inst, ok := b.ioInsts[ref.Module]
	if !ok {
		return nil, fmt.Errorf("unknown io module %q", ref.Module)
	}
	if ref.Port != "" {
		ports, ok := inst.(module.InputPorts)
		if !ok {
			return nil, fmt.Errorf("io module %q does not expose named input ports", ref.Module)
		}
		return ports.InputPort(ref.Port)
	}
	in, ok := inst.(module.Input)
	if !ok {
		return nil, fmt.Errorf("io module %q is not an Input", ref.Module)
	}
	return in, nil
}

func (b *builder) resolveOutput(ref EndpointRef) (module.Output, error) {
	if _, ok := b.spec.Chains[ref.Module]; ok {
		return b.buildChain(ref.Module)
	}
	if _, ok := b.spec.FanOuts[ref.Module]; ok {
		return b.buildFanOut(ref.Module)
	}

	inst, ok := b.ioInsts[ref.Module]
	if !ok {
		return nil, fmt.Errorf("unknown output target %q", ref.Module)
	}
	if ref.Port != "" {
		ports, ok := inst.(module.OutputPorts)
		if !ok {
			return nil, fmt.Errorf("io module %q does not expose named output ports", ref.Module)
		}
		return ports.OutputPort(ref.Port)
	}
	out, ok := inst.(module.Output)
	if !ok {
		return nil, fmt.Errorf("io module %q is not an Output", ref.Module)
	}
	return out, nil
}
