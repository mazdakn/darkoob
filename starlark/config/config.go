// Package config evaluates sandboxed Starlark pipeline scripts directly into
// ready-to-run *engine.Engine instances.
package config

import (
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/internal/netutil"
	"github.com/mazdakn/darkoob/internal/util"
	"github.com/mazdakn/darkoob/modules/transform/filter"
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	dkstar "github.com/mazdakn/darkoob/starlark"
)

const defaultMaxSteps uint64 = 1_000_000

// LoadConfig configures Starlark pipeline loading. Zero values apply safe defaults.
type LoadConfig struct {
	// Vars injects external string variables accessible to scripts via
	// var("key", default=...) and the predeclared vars dictionary.
	Vars map[string]string
	// LoadDir enables sandboxed load("module.star", ...) statements and
	// relative script file paths resolved strictly inside LoadDir. LoadFile
	// and ValidateFile default this to filepath.Dir(path) when empty.
	LoadDir string
	// Print installs a handler invoked when a Starlark script calls print(...).
	Print func(msg string)
	// MaxSteps sets the Starlark script evaluation step budget. Zero uses the
	// default (1,000,000); values above 10,000,000 are rejected.
	MaxSteps uint64
	// LogLevel, when non-empty, overrides any engine(log_level = ...) configured
	// by the script.
	LogLevel string
	// MetricsAddr, when non-empty, overrides any engine(metrics_addr = ...)
	// configured by the script.
	MetricsAddr string
}

// Result holds the built Engine along with its instantiated reachable I/O
// modules, optional flow Table, structured logger, and optional metrics
// listen address.
type Result struct {
	Engine      *engine.Engine
	Flows       *flow.Table
	IO          map[string]any
	Logger      *slog.Logger
	Chains      int
	MetricsAddr string
}

// Close stops the Engine (if running) and closes every wired module and the
// flow table. Safe to call multiple times, whether or not Engine.Run/Start was
// called.
func (r *Result) Close() error {
	if r == nil || r.Engine == nil {
		return nil
	}
	return r.Engine.Close()
}

// LoadFile reads, evaluates, validates, and builds a Starlark pipeline script
// from disk, enabling sandboxed load(...) and script file resolution relative
// to the script's directory.
func LoadFile(path string, cfg LoadConfig) (*Result, error) {
	data, absPath, cfg, err := prepareFile(path, cfg)
	if err != nil {
		return nil, err
	}
	return Load(absPath, data, cfg)
}

// Load evaluates a Starlark pipeline script from src (string, []byte, or
// io.Reader), validates the graph, instantiates reachable modules, and returns
// a ready-to-run *Result.
func Load(filename string, src any, cfg LoadConfig) (*Result, error) {
	env, err := eval(filename, src, cfg)
	if err != nil {
		return nil, err
	}
	return env.build()
}

// ValidateFile reads, evaluates, and statically validates a Starlark pipeline
// script from disk without opening sockets or creating files.
func ValidateFile(path string, cfg LoadConfig) error {
	data, absPath, cfg, err := prepareFile(path, cfg)
	if err != nil {
		return err
	}
	return Validate(absPath, data, cfg)
}

// Validate evaluates and statically validates a Starlark pipeline script
// without opening sockets or creating files.
func Validate(filename string, src any, cfg LoadConfig) error {
	_, err := eval(filename, src, cfg)
	return err
}

func prepareFile(path string, cfg LoadConfig) ([]byte, string, LoadConfig, error) {
	data, err := dkstar.ReadScriptFile(path, dkstar.MaxScriptBytes)
	if err != nil {
		return nil, "", cfg, fmt.Errorf("read starlark config %q: %w", path, err)
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, "", cfg, fmt.Errorf("resolve path %q: %w", path, err)
	}
	if cfg.LoadDir == "" {
		cfg.LoadDir = filepath.Dir(absPath)
	}
	return data, absPath, cfg, nil
}

type loadCacheEntry struct {
	globals starlark.StringDict
	err     error
}

type scriptEnv struct {
	vars          map[string]string
	loadRoot      *os.Root
	cache         map[string]*loadCacheEntry
	logLevelVar   slog.LevelVar
	runtimeLogger *slog.Logger

	defaultBufSize int
	logLevel       slog.Level
	metricsAddr    string

	flowsEnabled bool
	flowCfg      *flow.TableConfig

	txNames    map[string]struct{}
	ioDefs     map[string]*ioDef
	fanOutDefs map[string]*fanOutDef
	chainDefs  map[string]*chainDef
	reach      reachableSet
}

type ioCaps struct {
	isInput        bool
	isOutput       bool
	hasReplyInput  bool
	hasReplyOutput bool
}

type ioDef struct {
	caps  ioCaps
	build func(*buildState) (any, error)
}

type compiledRoute struct {
	target *endpointHandle
	rule   *filter.Rule
}

type fanOutDef struct {
	name         string
	kind         endpointKind
	bufSize      int
	backpressure engine.Backpressure
	branches     []*endpointHandle
	routes       []compiledRoute
	defaultTo    *endpointHandle
}

func (f *fanOutDef) forEachTarget(fn func(label string, target *endpointHandle) error) error {
	for i, br := range f.branches {
		if err := fn(fmt.Sprintf("branch[%d]", i), br); err != nil {
			return err
		}
	}
	for i, rt := range f.routes {
		if err := fn(fmt.Sprintf("route[%d]", i), rt.target); err != nil {
			return err
		}
	}
	if f.defaultTo != nil {
		return fn("default", f.defaultTo)
	}
	return nil
}

type chainDef struct {
	name         string
	enabled      bool
	trackFlows   bool
	from         []*endpointHandle
	fanIn        bool
	fanInBufSize int
	transforms   []engine.Transformer
	to           *endpointHandle
}

func eval(filename string, src any, cfg LoadConfig) (*scriptEnv, error) {
	maxSteps := defaultMaxSteps
	if cfg.MaxSteps > 0 {
		if cfg.MaxSteps > dkstar.MaxAllowedSteps {
			return nil, fmt.Errorf("starlark %s: max_steps must be in [1, %d], got %d", filename, dkstar.MaxAllowedSteps, cfg.MaxSteps)
		}
		maxSteps = cfg.MaxSteps
	}

	env := &scriptEnv{
		vars:       maps.Clone(cfg.Vars),
		cache:      make(map[string]*loadCacheEntry),
		logLevel:   slog.LevelInfo,
		txNames:    make(map[string]struct{}),
		ioDefs:     make(map[string]*ioDef),
		fanOutDefs: make(map[string]*fanOutDef),
		chainDefs:  make(map[string]*chainDef),
	}
	env.logLevelVar.Set(slog.Level(math.MaxInt))
	env.runtimeLogger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: &env.logLevelVar}))

	if cfg.LoadDir != "" {
		root, err := os.OpenRoot(cfg.LoadDir)
		if err != nil {
			return nil, fmt.Errorf("starlark %s: open config directory %q: %w", filename, cfg.LoadDir, err)
		}
		defer func() { _ = root.Close() }()
		env.loadRoot = root

		if filename != "" {
			if baseAbs, err := filepath.Abs(cfg.LoadDir); err == nil {
				entryPath := filename
				if !filepath.IsAbs(entryPath) {
					entryPath = filepath.Join(baseAbs, entryPath)
				}
				if rel, err := filepath.Rel(baseAbs, filepath.Clean(entryPath)); err == nil &&
					rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
					env.cache[filepath.ToSlash(rel)] = nil
				}
			}
		}
	}

	thread := &starlark.Thread{
		Name: filename,
		Print: func(_ *starlark.Thread, msg string) {
			if cfg.Print != nil {
				cfg.Print(msg)
			}
		},
		Load: env.loadModule,
	}
	thread.SetMaxExecutionSteps(maxSteps)

	if _, err := starlark.ExecFileOptions(dkstar.FileOptions(), thread, filename, src, env.predeclared()); err != nil {
		return nil, fmt.Errorf("starlark %s: %w", filename, err)
	}

	if cfg.LogLevel != "" {
		if err := env.setLogLevel(cfg.LogLevel); err != nil {
			return nil, fmt.Errorf("validate %s: %w", filename, err)
		}
	}
	if cfg.MetricsAddr != "" {
		if err := env.setMetricsAddr(cfg.MetricsAddr); err != nil {
			return nil, fmt.Errorf("validate %s: metrics_addr: %w", filename, err)
		}
	}

	if err := env.validate(); err != nil {
		return nil, fmt.Errorf("validate %s: %w", filename, err)
	}
	return env, nil
}

func (e *scriptEnv) setLogLevel(s string) error {
	lvl, err := util.ParseLogLevel(strings.ToLower(s))
	if err != nil {
		return err
	}
	e.logLevel = lvl
	return nil
}

func (e *scriptEnv) setMetricsAddr(addr string) error {
	if addr != "" {
		if err := netutil.ValidateHostPort(addr, true, true); err != nil {
			return err
		}
	}
	e.metricsAddr = addr
	return nil
}

func (e *scriptEnv) endpointKindOf(name string) (endpointKind, bool) {
	if _, ok := e.ioDefs[name]; ok {
		return kindIO, true
	}
	if fo, ok := e.fanOutDefs[name]; ok {
		return fo.kind, true
	}
	if _, ok := e.chainDefs[name]; ok {
		return kindChain, true
	}
	return "", false
}

func (e *scriptEnv) registerEndpoint(name string, kind endpointKind) error {
	if name == "" {
		return fmt.Errorf("%s name must not be empty", kind)
	}
	if strings.Contains(name, ".") {
		return fmt.Errorf("%s name %q must not contain '.'", kind, name)
	}
	if prev, exists := e.endpointKindOf(name); exists {
		return fmt.Errorf("duplicate endpoint name %q used by both %s and %s", name, prev, kind)
	}
	return nil
}

func (e *scriptEnv) loadModule(thread *starlark.Thread, modName string) (starlark.StringDict, error) {
	if e.loadRoot == nil {
		return nil, fmt.Errorf("load(%q): module loading is disabled", modName)
	}
	key := filepath.ToSlash(filepath.Clean(filepath.FromSlash(modName)))
	if entry, ok := e.cache[key]; ok {
		if entry == nil {
			return nil, fmt.Errorf("load(%q): cycle in load graph", modName)
		}
		return entry.globals, entry.err
	}

	e.cache[key] = nil

	data, err := e.readSandboxedFile(modName)
	if err != nil {
		e.cache[key] = &loadCacheEntry{err: err}
		return nil, fmt.Errorf("load(%q): %w", modName, err)
	}

	globals, err := starlark.ExecFileOptions(dkstar.FileOptions(), thread, modName, data, e.predeclared())
	e.cache[key] = &loadCacheEntry{globals: globals, err: err}
	return globals, err
}

func (e *scriptEnv) readSandboxedFile(relPath string) ([]byte, error) {
	if e.loadRoot == nil {
		return nil, fmt.Errorf("file path %q requires a config directory", relPath)
	}
	if relPath == "" {
		return nil, fmt.Errorf("file path must not be empty")
	}
	if filepath.IsAbs(relPath) {
		return nil, fmt.Errorf("absolute paths are not allowed: %q", relPath)
	}
	f, err := e.loadRoot.Open(filepath.Clean(filepath.FromSlash(relPath)))
	if err != nil {
		return nil, fmt.Errorf("path %q: %w", relPath, err)
	}
	defer func() { _ = f.Close() }()
	return dkstar.ReadScript(f, relPath, dkstar.MaxScriptBytes)
}

type reachableSet struct {
	io      map[string]bool
	fanOuts map[string]bool
	chains  map[string]bool
}

func (e *scriptEnv) validateIOEndpoint(ep *endpointHandle, wantInput bool) error {
	def, ok := e.ioDefs[ep.module]
	if !ok {
		if wantInput {
			return fmt.Errorf("unknown io module %q", ep.module)
		}
		return fmt.Errorf("unknown output target %q", ep.module)
	}
	if ep.reply {
		if wantInput && !def.caps.hasReplyInput {
			return fmt.Errorf("io module %q does not expose a reply input", ep.module)
		}
		if !wantInput && !def.caps.hasReplyOutput {
			return fmt.Errorf("io module %q does not expose a reply output", ep.module)
		}
		return nil
	}
	if wantInput && !def.caps.isInput {
		return fmt.Errorf("io module %q is not an Input", ep.module)
	}
	if !wantInput && !def.caps.isOutput {
		return fmt.Errorf("io module %q is not an Output", ep.module)
	}
	return nil
}

func (e *scriptEnv) validateInputEndpoint(ep *endpointHandle) error {
	if ep.kind != kindIO {
		return fmt.Errorf("must be an io module")
	}
	return e.validateIOEndpoint(ep, true)
}

func (e *scriptEnv) validateOutputEndpoint(ep *endpointHandle) error {
	if ep == nil {
		return nil
	}
	switch ep.kind {
	case kindChain:
		if target, ok := e.chainDefs[ep.module]; ok && !target.enabled {
			return fmt.Errorf("references disabled chain %q", ep.module)
		}
		return nil
	case kindFanOut, kindRouter:
		return nil
	case kindIO:
		return e.validateIOEndpoint(ep, false)
	default:
		return fmt.Errorf("unsupported output kind %q", ep.kind)
	}
}

func (e *scriptEnv) validate() error {
	boundChains := 0
	boundInputs := make(map[string]string)

	for _, name := range slices.Sorted(maps.Keys(e.chainDefs)) {
		ch := e.chainDefs[name]
		if !ch.enabled {
			continue
		}
		for i, from := range ch.from {
			if err := e.validateInputEndpoint(from); err != nil {
				return fmt.Errorf("chain %q: input[%d] %q: %w", name, i, from.String(), err)
			}
			key := from.String()
			if prev, exists := boundInputs[key]; exists {
				if prev == name {
					return fmt.Errorf("chain %q: duplicate input binding %q", name, key)
				}
				return fmt.Errorf("chain %q: input %q is already bound to chain %q", name, key, prev)
			}
			boundInputs[key] = name
		}
		if len(ch.from) > 0 {
			boundChains++
		}
	}

	if boundChains == 0 {
		return fmt.Errorf("pipeline has no enabled chains with bound inputs")
	}

	reach := reachableSet{
		io:      make(map[string]bool),
		fanOuts: make(map[string]bool),
		chains:  make(map[string]bool),
	}
	visiting := make(map[string]bool)
	visited := make(map[string]bool)
	var checkEndpoint func(ep *endpointHandle) error
	checkEndpoint = func(ep *endpointHandle) error {
		if ep == nil {
			return nil
		}
		if ep.kind == kindIO {
			reach.io[ep.module] = true
			return nil
		}
		key := string(ep.kind) + ":" + ep.module
		if visiting[key] {
			return fmt.Errorf("cycle detected in pipeline graph at %s %q", ep.kind, ep.module)
		}
		if visited[key] {
			return nil
		}
		visiting[key] = true
		defer delete(visiting, key)

		switch ep.kind {
		case kindChain:
			ch := e.chainDefs[ep.module]
			if ch == nil || !ch.enabled {
				return nil
			}
			reach.chains[ep.module] = true
			for _, from := range ch.from {
				reach.io[from.module] = true
			}
			if ch.to != nil {
				if err := e.validateOutputEndpoint(ch.to); err != nil {
					return fmt.Errorf("chain %q: output %q: %w", ep.module, ch.to.String(), err)
				}
				if err := checkEndpoint(ch.to); err != nil {
					return err
				}
			}
		case kindFanOut, kindRouter:
			fo := e.fanOutDefs[ep.module]
			if fo == nil {
				return nil
			}
			reach.fanOuts[ep.module] = true
			if err := fo.forEachTarget(func(label string, target *endpointHandle) error {
				if err := e.validateOutputEndpoint(target); err != nil {
					return fmt.Errorf("%s %q %s %q: %w", fo.kind, ep.module, label, target.String(), err)
				}
				return checkEndpoint(target)
			}); err != nil {
				return err
			}
		}

		visited[key] = true
		return nil
	}

	for _, name := range slices.Sorted(maps.Keys(e.chainDefs)) {
		ch := e.chainDefs[name]
		if ch.enabled && len(ch.from) > 0 {
			if err := checkEndpoint(&endpointHandle{module: name, kind: kindChain}); err != nil {
				return err
			}
		}
	}
	e.reach = reach
	return nil
}

type buildState struct {
	env        *scriptEnv
	flows      *flow.Table
	ioInsts    map[string]any
	chainInsts map[string]*engine.Chain
	foInsts    map[string]engine.Output
	closers    []io.Closer
}

func (b *buildState) trackCloser(v any) {
	if c, ok := v.(io.Closer); ok {
		b.closers = append(b.closers, c)
	}
}

func (b *buildState) cleanup() {
	for i := len(b.closers) - 1; i >= 0; i-- {
		_ = b.closers[i].Close()
	}
}

func (e *scriptEnv) build() (*Result, error) {
	e.logLevelVar.Set(e.logLevel)

	bs := &buildState{
		env:        e,
		ioInsts:    make(map[string]any),
		chainInsts: make(map[string]*engine.Chain),
		foInsts:    make(map[string]engine.Output),
	}

	res, err := bs.run()
	if err != nil {
		bs.cleanup()
		return nil, err
	}
	return res, nil
}

func (b *buildState) run() (*Result, error) {
	reach := b.env.reach
	logger := b.env.runtimeLogger

	if b.env.flowsEnabled && b.env.flowCfg != nil {
		c := *b.env.flowCfg
		c.Logger = logger
		tbl, err := flow.NewTable(c)
		if err != nil {
			return nil, fmt.Errorf("flows: %w", err)
		}
		b.flows = tbl
		b.trackCloser(tbl)
	}

	for _, name := range slices.Sorted(maps.Keys(reach.io)) {
		def := b.env.ioDefs[name]
		inst, err := def.build(b)
		if err != nil {
			return nil, fmt.Errorf("io %q: %w", name, err)
		}
		b.ioInsts[name] = inst
		b.trackCloser(inst)
	}

	eng := engine.New(engine.Config{
		Logger:     logger,
		Flows:      b.flows,
		BufferSize: b.env.defaultBufSize,
	})

	chainNames := slices.Sorted(maps.Keys(reach.chains))
	for _, name := range chainNames {
		ch, err := b.buildChain(name)
		if err != nil {
			return nil, err
		}
		if err := eng.AddChain(ch); err != nil {
			return nil, err
		}
	}

	for _, name := range chainNames {
		ch := b.env.chainDefs[name]
		if len(ch.from) == 0 {
			continue
		}
		inputs := make([]engine.Input, 0, len(ch.from))
		for _, from := range ch.from {
			in, err := b.resolveInput(from)
			if err != nil {
				return nil, fmt.Errorf("chain %q input %q: %w", name, from.String(), err)
			}
			inputs = append(inputs, in)
		}
		if err := eng.Bind(name, inputs...); err != nil {
			return nil, err
		}
	}

	return &Result{
		Engine:      eng,
		Flows:       b.flows,
		IO:          b.ioInsts,
		Logger:      logger,
		Chains:      len(chainNames),
		MetricsAddr: b.env.metricsAddr,
	}, nil
}

func (b *buildState) buildChain(name string) (*engine.Chain, error) {
	if existing, ok := b.chainInsts[name]; ok {
		return existing, nil
	}
	def := b.env.chainDefs[name]
	cfg := engine.ChainConfig{
		Name:                name,
		Transformers:        def.transforms,
		DisableFlowTracking: !def.trackFlows,
		FanIn:               def.fanIn,
		BufferSize:          def.fanInBufSize,
	}
	if def.to != nil {
		out, err := b.resolveOutput(def.to)
		if err != nil {
			return nil, fmt.Errorf("chain %q output %q: %w", name, def.to.String(), err)
		}
		cfg.Output = out
	}

	ch, err := engine.NewChain(cfg)
	if err != nil {
		return nil, err
	}
	b.chainInsts[name] = ch
	return ch, nil
}

func (b *buildState) buildFanOut(name string) (engine.Output, error) {
	if existing, ok := b.foInsts[name]; ok {
		return existing, nil
	}
	def := b.env.fanOutDefs[name]

	if def.kind == kindFanOut {
		bufSize := def.bufSize
		if bufSize <= 0 && b.env.defaultBufSize > 0 {
			bufSize = b.env.defaultBufSize
		}
		branches := make([]engine.Output, 0, len(def.branches))
		for _, br := range def.branches {
			out, err := b.resolveOutput(br)
			if err != nil {
				return nil, fmt.Errorf("fanout %q branch %q: %w", name, br.String(), err)
			}
			branches = append(branches, out)
		}
		fo, err := engine.NewFanOut(engine.FanOutConfig{
			Name:         name,
			Branches:     branches,
			BufferSize:   bufSize,
			Backpressure: def.backpressure,
		})
		if err != nil {
			return nil, err
		}
		b.foInsts[name] = fo
		return fo, nil
	}

	branches, routerFn, err := b.buildRoutedFanOut(name, def)
	if err != nil {
		return nil, err
	}
	rt, err := engine.NewRouter(engine.RouterConfig{
		Name:     name,
		Branches: branches,
		Route:    routerFn,
	})
	if err != nil {
		return nil, err
	}
	b.foInsts[name] = rt
	return rt, nil
}

func (b *buildState) buildRoutedFanOut(name string, def *fanOutDef) ([]engine.Output, engine.RouteFunc, error) {
	var branches []engine.Output
	branchIdx := make(map[string]int)

	intern := func(ep *endpointHandle) (int, error) {
		key := ep.String()
		if idx, ok := branchIdx[key]; ok {
			return idx, nil
		}
		out, err := b.resolveOutput(ep)
		if err != nil {
			return -1, err
		}
		idx := len(branches)
		branches = append(branches, out)
		branchIdx[key] = idx
		return idx, nil
	}

	type entry struct {
		rule *filter.Rule
		idx  int
	}
	entries := make([]entry, 0, len(def.routes))
	for i, rt := range def.routes {
		idx, err := intern(rt.target)
		if err != nil {
			return nil, nil, fmt.Errorf("router %q route[%d] target %q: %w", name, i, rt.target.String(), err)
		}
		entries = append(entries, entry{rule: rt.rule, idx: idx})
	}

	defaultIdx := -1
	if def.defaultTo != nil {
		var err error
		defaultIdx, err = intern(def.defaultTo)
		if err != nil {
			return nil, nil, fmt.Errorf("router %q default %q: %w", name, def.defaultTo.String(), err)
		}
	}

	router := func(pkt *packet.Packet) int {
		for _, e := range entries {
			if e.rule.Match(pkt) {
				return e.idx
			}
		}
		return defaultIdx
	}
	return branches, router, nil
}

type (
	replyInputter  interface{ ReplyInput() engine.Input }
	replyOutputter interface{ ReplyOutput() engine.Output }
)

func (b *buildState) resolveInput(ep *endpointHandle) (engine.Input, error) {
	inst, ok := b.ioInsts[ep.module]
	if !ok {
		return nil, fmt.Errorf("unknown io module %q", ep.module)
	}
	if ep.reply {
		ri, ok := inst.(replyInputter)
		if !ok {
			return nil, fmt.Errorf("io module %q does not expose a reply input", ep.module)
		}
		return ri.ReplyInput(), nil
	}
	in, ok := inst.(engine.Input)
	if !ok {
		return nil, fmt.Errorf("io module %q is not an Input", ep.module)
	}
	return in, nil
}

func (b *buildState) resolveOutput(ep *endpointHandle) (engine.Output, error) {
	switch ep.kind {
	case kindChain:
		return b.buildChain(ep.module)
	case kindFanOut, kindRouter:
		return b.buildFanOut(ep.module)
	}
	inst, ok := b.ioInsts[ep.module]
	if !ok {
		return nil, fmt.Errorf("unknown output target %q", ep.module)
	}
	if ep.reply {
		ro, ok := inst.(replyOutputter)
		if !ok {
			return nil, fmt.Errorf("io module %q does not expose a reply output", ep.module)
		}
		return ro.ReplyOutput(), nil
	}
	out, ok := inst.(engine.Output)
	if !ok {
		return nil, fmt.Errorf("io module %q is not an Output", ep.module)
	}
	return out, nil
}
