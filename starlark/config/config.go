// Package config evaluates sandboxed Starlark pipeline scripts directly into
// ready-to-run *engine.Engine instances.
package config

import (
	"errors"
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
	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/packet"
	dkstar "github.com/mazdakn/darkoob/starlark"
	"github.com/mazdakn/darkoob/transform/filter"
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
	loadDir       string
	cache         map[string]*loadCacheEntry
	logLevelVar   slog.LevelVar
	runtimeLogger *slog.Logger

	defaultBufSize int
	logLevel       string
	metricsAddr    string

	flowsEnabled bool
	flowCfg      *flow.TableConfig

	endpoints  map[string]endpointKind
	txNames    map[string]struct{}
	ioDefs     map[string]*ioDef
	fanOutDefs map[string]*fanOutDef
	chainDefs  map[string]*chainDef
}

type ioCaps struct {
	isInput        bool
	isOutput       bool
	hasReplyInput  bool
	hasReplyOutput bool
}

type ioDef struct {
	name  string
	caps  ioCaps
	build func(*buildState) (any, error)
}

type compiledRoute struct {
	target *endpointHandle
	rule   *filter.Rule
}

type fanOutDef struct {
	name         string
	bufSize      int
	backpressure engine.Backpressure
	branches     []*endpointHandle
	routes       []compiledRoute
	defaultTo    *endpointHandle
}

func (f *fanOutDef) forEachTarget(fn func(*endpointHandle) error) error {
	for _, br := range f.branches {
		if err := fn(br); err != nil {
			return err
		}
	}
	for _, rt := range f.routes {
		if err := fn(rt.target); err != nil {
			return err
		}
	}
	if f.defaultTo != nil {
		return fn(f.defaultTo)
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
		loadDir:    cfg.LoadDir,
		cache:      make(map[string]*loadCacheEntry),
		endpoints:  make(map[string]endpointKind),
		txNames:    make(map[string]struct{}),
		ioDefs:     make(map[string]*ioDef),
		fanOutDefs: make(map[string]*fanOutDef),
		chainDefs:  make(map[string]*chainDef),
	}
	env.logLevelVar.Set(slog.Level(math.MaxInt))
	env.runtimeLogger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: &env.logLevelVar}))

	if cfg.LoadDir != "" && filename != "" {
		entryPath := filename
		if !filepath.IsAbs(entryPath) {
			entryPath = filepath.Join(cfg.LoadDir, entryPath)
		}
		if resolved, err := evalSymlinksAllowMissing(filepath.Clean(entryPath)); err == nil {
			env.cache[resolved] = nil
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
		if _, err := util.ParseLogLevel(cfg.LogLevel); err != nil {
			return nil, fmt.Errorf("validate %s: %w", filename, err)
		}
		env.logLevel = strings.ToLower(cfg.LogLevel)
	}
	if cfg.MetricsAddr != "" {
		if err := netutil.ValidateHostPort(cfg.MetricsAddr, true, true); err != nil {
			return nil, fmt.Errorf("validate %s: metrics_addr: %w", filename, err)
		}
		env.metricsAddr = cfg.MetricsAddr
	}

	if err := env.validate(); err != nil {
		return nil, fmt.Errorf("validate %s: %w", filename, err)
	}
	return env, nil
}

func (e *scriptEnv) registerEndpoint(name string, kind endpointKind) error {
	if name == "" {
		return fmt.Errorf("%s name must not be empty", kind)
	}
	if strings.Contains(name, ".") {
		return fmt.Errorf("%s name %q must not contain '.'", kind, name)
	}
	if prev, exists := e.endpoints[name]; exists {
		return fmt.Errorf("duplicate endpoint name %q used by both %s and %s", name, prev, kind)
	}
	e.endpoints[name] = kind
	return nil
}

func (e *scriptEnv) loadModule(thread *starlark.Thread, modName string) (starlark.StringDict, error) {
	if e.loadDir == "" {
		return nil, fmt.Errorf("load(%q): module loading is disabled", modName)
	}
	target, err := e.resolveSandboxedPath(modName)
	if err != nil {
		return nil, fmt.Errorf("load(%q): %w", modName, err)
	}

	if entry, ok := e.cache[target]; ok {
		if entry == nil {
			return nil, fmt.Errorf("load(%q): cycle in load graph", modName)
		}
		return entry.globals, entry.err
	}

	e.cache[target] = nil

	data, err := dkstar.ReadScriptFile(target, dkstar.MaxScriptBytes)
	if err != nil {
		e.cache[target] = &loadCacheEntry{err: err}
		return nil, err
	}

	globals, err := starlark.ExecFileOptions(dkstar.FileOptions(), thread, target, data, e.predeclared())
	e.cache[target] = &loadCacheEntry{globals: globals, err: err}
	return globals, err
}

func isPathWithinDir(dir, target string) bool {
	rel, err := filepath.Rel(dir, target)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func evalSymlinksAllowMissing(path string) (string, error) {
	var tail []string
	cur := path
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if fi, err := os.Lstat(cur); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("dangling symlink %q", cur)
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(path), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func (e *scriptEnv) resolveSandboxedPath(relPath string) (string, error) {
	if e.loadDir == "" {
		return "", fmt.Errorf("file path %q requires a config directory", relPath)
	}
	if relPath == "" {
		return "", fmt.Errorf("file path must not be empty")
	}
	if filepath.IsAbs(relPath) {
		return "", fmt.Errorf("absolute paths are not allowed: %q", relPath)
	}
	baseDir, err := filepath.Abs(e.loadDir)
	if err != nil {
		return "", err
	}
	target := filepath.Clean(filepath.Join(baseDir, filepath.FromSlash(relPath)))
	if !isPathWithinDir(baseDir, target) {
		return "", fmt.Errorf("path %q escapes config directory", relPath)
	}

	realBase, err := evalSymlinksAllowMissing(baseDir)
	if err != nil {
		return "", fmt.Errorf("resolve config directory: %w", err)
	}
	realTarget, err := evalSymlinksAllowMissing(target)
	if err != nil {
		return "", fmt.Errorf("path %q: %w", relPath, err)
	}
	if !isPathWithinDir(realBase, realTarget) {
		return "", fmt.Errorf("path %q escapes config directory", relPath)
	}
	return realTarget, nil
}

type reachableSet struct {
	io      map[string]bool
	fanOuts map[string]bool
	chains  map[string]bool
}

func (e *scriptEnv) reachable() reachableSet {
	r := reachableSet{
		io:      make(map[string]bool),
		fanOuts: make(map[string]bool),
		chains:  make(map[string]bool),
	}

	var visitEndpoint func(ep *endpointHandle)
	var visitChain func(name string)
	var visitFanOut func(name string)

	visitEndpoint = func(ep *endpointHandle) {
		if ep == nil {
			return
		}
		switch ep.kind {
		case kindIO:
			r.io[ep.module] = true
		case kindFanOut:
			visitFanOut(ep.module)
		case kindChain:
			visitChain(ep.module)
		}
	}

	visitChain = func(name string) {
		if r.chains[name] {
			return
		}
		ch, ok := e.chainDefs[name]
		if !ok || !ch.enabled {
			return
		}
		r.chains[name] = true
		for _, from := range ch.from {
			r.io[from.module] = true
		}
		visitEndpoint(ch.to)
	}

	visitFanOut = func(name string) {
		if r.fanOuts[name] {
			return
		}
		fo, ok := e.fanOutDefs[name]
		if !ok {
			return
		}
		r.fanOuts[name] = true
		_ = fo.forEachTarget(func(ep *endpointHandle) error {
			visitEndpoint(ep)
			return nil
		})
	}

	for _, name := range slices.Sorted(maps.Keys(e.chainDefs)) {
		ch := e.chainDefs[name]
		if ch.enabled && len(ch.from) > 0 {
			visitChain(name)
		}
	}
	return r
}

func (e *scriptEnv) validateInputEndpoint(ep *endpointHandle) error {
	if ep.kind != kindIO {
		return fmt.Errorf("must be an io module")
	}
	def, ok := e.ioDefs[ep.module]
	if !ok {
		return fmt.Errorf("unknown io module %q", ep.module)
	}
	if ep.reply {
		if !def.caps.hasReplyInput {
			return fmt.Errorf("io module %q does not expose a reply input", ep.module)
		}
		return nil
	}
	if !def.caps.isInput {
		return fmt.Errorf("io module %q is not an Input", ep.module)
	}
	return nil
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
	case kindFanOut:
		return nil
	case kindIO:
		def, ok := e.ioDefs[ep.module]
		if !ok {
			return fmt.Errorf("unknown output target %q", ep.module)
		}
		if ep.reply {
			if !def.caps.hasReplyOutput {
				return fmt.Errorf("io module %q does not expose a reply output", ep.module)
			}
			return nil
		}
		if !def.caps.isOutput {
			return fmt.Errorf("io module %q is not an Output", ep.module)
		}
		return nil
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

	visiting := make(map[string]bool)
	visited := make(map[string]bool)
	var checkEndpoint func(ep *endpointHandle) error
	checkEndpoint = func(ep *endpointHandle) error {
		if ep == nil || ep.kind == kindIO {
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
			if ch.to != nil {
				if err := e.validateOutputEndpoint(ch.to); err != nil {
					return fmt.Errorf("chain %q: output %q: %w", ep.module, ch.to.String(), err)
				}
				if err := checkEndpoint(ch.to); err != nil {
					return err
				}
			}
		case kindFanOut:
			fo := e.fanOutDefs[ep.module]
			if fo == nil {
				return nil
			}
			for i, br := range fo.branches {
				if err := e.validateOutputEndpoint(br); err != nil {
					return fmt.Errorf("fanout %q branch[%d] %q: %w", ep.module, i, br.String(), err)
				}
			}
			for i, rt := range fo.routes {
				if err := e.validateOutputEndpoint(rt.target); err != nil {
					return fmt.Errorf("fanout %q route[%d] %q: %w", ep.module, i, rt.target.String(), err)
				}
			}
			if fo.defaultTo != nil {
				if err := e.validateOutputEndpoint(fo.defaultTo); err != nil {
					return fmt.Errorf("fanout %q default %q: %w", ep.module, fo.defaultTo.String(), err)
				}
			}
			if err := fo.forEachTarget(checkEndpoint); err != nil {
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
	return nil
}

type buildState struct {
	env        *scriptEnv
	logger     *slog.Logger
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
	lvl, err := util.ParseLogLevel(e.logLevel)
	if err != nil {
		return nil, err
	}
	e.logLevelVar.Set(lvl)

	bs := &buildState{
		env:        e,
		logger:     e.runtimeLogger,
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
	reach := b.env.reachable()

	if b.env.flowsEnabled && b.env.flowCfg != nil {
		c := *b.env.flowCfg
		c.Logger = b.logger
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

	for _, name := range slices.Sorted(maps.Keys(reach.chains)) {
		if _, err := b.buildChain(name); err != nil {
			return nil, err
		}
	}

	eng := engine.New(engine.Config{
		Logger:     b.logger,
		Flows:      b.flows,
		BufferSize: b.env.defaultBufSize,
	})

	for _, name := range slices.Sorted(maps.Keys(reach.chains)) {
		if err := eng.AddChain(b.chainInsts[name]); err != nil {
			return nil, err
		}
	}

	for _, name := range slices.Sorted(maps.Keys(reach.chains)) {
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
		Logger:      b.logger,
		Chains:      len(reach.chains),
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

	if len(def.branches) > 0 {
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
			return nil, nil, fmt.Errorf("fanout %q route[%d] target %q: %w", name, i, rt.target.String(), err)
		}
		entries = append(entries, entry{rule: rt.rule, idx: idx})
	}

	defaultIdx := -1
	if def.defaultTo != nil {
		var err error
		defaultIdx, err = intern(def.defaultTo)
		if err != nil {
			return nil, nil, fmt.Errorf("fanout %q default %q: %w", name, def.defaultTo.String(), err)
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
	case kindFanOut:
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
