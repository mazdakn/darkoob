// Package config evaluates sandboxed Starlark pipeline scripts directly into
// ready-to-run *engine.Engine instances.
package config

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/engine"
	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/internal/starutil"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/transform/filter"
)

const (
	defaultMaxSteps uint64 = 1_000_000
	maxAllowedSteps uint64 = 10_000_000
)

// ParseLogLevel parses a canonical log level name ("debug", "info", "warn",
// "error"). An empty string defaults to slog.LevelInfo.
func ParseLogLevel(level string) (slog.Level, error) {
	switch strings.ToLower(level) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("invalid log level %q (supported: debug, info, warn, error)", level)
	}
}

// NewLogger constructs a structured text logger writing to stderr at the given
// level (empty defaults to "info").
func NewLogger(level string) (*slog.Logger, error) {
	lvl, err := ParseLogLevel(level)
	if err != nil {
		return nil, err
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl})), nil
}

// Option configures Starlark pipeline loading.
type Option func(*loadOptions)

type loadOptions struct {
	vars        map[string]string
	loadDir     string
	printFn     func(string)
	maxSteps    uint64
	maxStepsSet bool
	logLevel    string
	logLevelSet bool
}

// WithVars injects external string variables accessible to scripts via
// var("key", default=...) and the predeclared vars dictionary.
func WithVars(vars map[string]string) Option {
	return func(o *loadOptions) {
		if len(vars) == 0 {
			return
		}
		if o.vars == nil {
			o.vars = make(map[string]string, len(vars))
		}
		maps.Copy(o.vars, vars)
	}
}

// WithLoadDir enables sandboxed load("module.star", ...) statements and
// relative script file paths resolved strictly inside dir. LoadFile and
// ValidateFile set this automatically to filepath.Dir(path).
func WithLoadDir(dir string) Option {
	return func(o *loadOptions) {
		o.loadDir = dir
	}
}

// WithPrint installs a handler invoked when a Starlark script calls print(...).
func WithPrint(fn func(msg string)) Option {
	return func(o *loadOptions) {
		o.printFn = fn
	}
}

// WithMaxSteps sets the Starlark script evaluation step budget.
// Must be in [1, 10_000_000]; defaults to 1,000,000.
func WithMaxSteps(steps uint64) Option {
	return func(o *loadOptions) {
		o.maxSteps = steps
		o.maxStepsSet = true
	}
}

// WithLogLevel overrides any engine(log_level = ...) configured by the script.
func WithLogLevel(level string) Option {
	return func(o *loadOptions) {
		o.logLevel = level
		o.logLevelSet = true
	}
}

// Result holds the built Engine along with its instantiated reachable I/O
// modules, optional flow Table, and structured logger.
type Result struct {
	Engine  *engine.Engine
	Flows   *flow.Table
	IO      map[string]any
	Logger  *slog.Logger
	Chains  int
	closers []io.Closer
}

// Close closes every instantiated module implementing io.Closer in LIFO order.
// Call this if you abandon a Result without running Engine.Run/Start+Stop.
func (r *Result) Close() error {
	if r == nil {
		return nil
	}
	var firstErr error
	for i := len(r.closers) - 1; i >= 0; i-- {
		if err := r.closers[i].Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// LoadFile reads, evaluates, validates, and builds a Starlark pipeline script
// from disk, enabling sandboxed load(...) and script file resolution relative
// to the script's directory.
func LoadFile(path string, opts ...Option) (*Result, error) {
	data, absPath, allOpts, err := prepareFile(path, opts)
	if err != nil {
		return nil, err
	}
	return Load(absPath, data, allOpts...)
}

// Load evaluates a Starlark pipeline script from src (string, []byte, or
// io.Reader), validates the graph, instantiates reachable modules, and returns
// a ready-to-run *Result.
func Load(filename string, src any, opts ...Option) (*Result, error) {
	env, err := eval(filename, src, opts...)
	if err != nil {
		return nil, err
	}
	return env.build()
}

// ValidateFile reads, evaluates, and statically validates a Starlark pipeline
// script from disk without opening sockets or creating files.
func ValidateFile(path string, opts ...Option) error {
	data, absPath, allOpts, err := prepareFile(path, opts)
	if err != nil {
		return err
	}
	return Validate(absPath, data, allOpts...)
}

// Validate evaluates and statically validates a Starlark pipeline script
// without opening sockets or creating files.
func Validate(filename string, src any, opts ...Option) error {
	_, err := eval(filename, src, opts...)
	return err
}

func prepareFile(path string, opts []Option) ([]byte, string, []Option, error) {
	data, err := starutil.ReadScriptFile(path, starutil.MaxScriptBytes)
	if err != nil {
		return nil, "", nil, fmt.Errorf("read starlark config %q: %w", path, err)
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, "", nil, fmt.Errorf("resolve path %q: %w", path, err)
	}
	allOpts := make([]Option, 0, len(opts)+1)
	allOpts = append(allOpts, WithLoadDir(filepath.Dir(absPath)))
	allOpts = append(allOpts, opts...)
	return data, absPath, allOpts, nil
}

type loadCacheEntry struct {
	globals starlark.StringDict
	err     error
}

type scriptEnv struct {
	vars    map[string]string
	loadDir string
	cache   map[string]*loadCacheEntry

	defaultBufSize int
	logLevel       string

	flowsEnabled bool
	flowBuild    func(*slog.Logger) (*flow.Table, error)

	endpoints  map[string]endpointKind
	ioDefs     map[string]*ioDef
	txDefs     map[string]*txDef
	fanOutDefs map[string]*fanOutDef
	chainDefs  map[string]*chainDef
}

type ioDef struct {
	name  string
	build func(*buildState) (any, error)
}

type txDef struct {
	name  string
	build func(*buildState) (module.Transformer, error)
}

type compiledRoute struct {
	target *endpointHandle
	rule   *filter.Rule
}

type fanOutDef struct {
	name         string
	mode         string
	bufSize      int
	backpressure engine.Backpressure
	branches     []*endpointHandle
	routes       []compiledRoute
	defaultTo    *endpointHandle
}

type chainDef struct {
	name         string
	enabled      bool
	trackFlows   bool
	from         []*endpointHandle
	fanIn        bool
	fanInBufSize int
	transforms   []*transformHandle
	to           *endpointHandle
}

func eval(filename string, src any, opts ...Option) (*scriptEnv, error) {
	var lo loadOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&lo)
		}
	}

	maxSteps := defaultMaxSteps
	if lo.maxStepsSet {
		if lo.maxSteps == 0 || lo.maxSteps > maxAllowedSteps {
			return nil, fmt.Errorf("starlark %s: max_steps must be in [1, %d], got %d", filename, maxAllowedSteps, lo.maxSteps)
		}
		maxSteps = lo.maxSteps
	}

	env := &scriptEnv{
		vars:       lo.vars,
		loadDir:    lo.loadDir,
		cache:      make(map[string]*loadCacheEntry),
		endpoints:  make(map[string]endpointKind),
		ioDefs:     make(map[string]*ioDef),
		txDefs:     make(map[string]*txDef),
		fanOutDefs: make(map[string]*fanOutDef),
		chainDefs:  make(map[string]*chainDef),
	}
	if lo.loadDir != "" && filename != "" {
		entryPath := filename
		if !filepath.IsAbs(entryPath) {
			entryPath = filepath.Join(lo.loadDir, entryPath)
		}
		if resolved, err := evalSymlinksAllowMissing(filepath.Clean(entryPath)); err == nil {
			env.cache[resolved] = nil
		}
	}

	thread := &starlark.Thread{
		Name: filename,
		Print: func(_ *starlark.Thread, msg string) {
			if lo.printFn != nil {
				lo.printFn(msg)
			}
		},
		Load: env.loadModule,
	}
	thread.SetMaxExecutionSteps(maxSteps)

	if _, err := starlark.ExecFileOptions(starutil.FileOptions(), thread, filename, src, env.predeclared()); err != nil {
		return nil, fmt.Errorf("starlark %s: %w", filename, err)
	}

	if lo.logLevelSet {
		if _, err := ParseLogLevel(lo.logLevel); err != nil {
			return nil, fmt.Errorf("validate %s: %w", filename, err)
		}
		env.logLevel = strings.ToLower(lo.logLevel)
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

	data, err := starutil.ReadScriptFile(target, starutil.MaxScriptBytes)
	if err != nil {
		e.cache[target] = &loadCacheEntry{err: err}
		return nil, err
	}

	globals, err := starlark.ExecFileOptions(starutil.FileOptions(), thread, target, data, e.predeclared())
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
	tx      map[string]bool
	fanOuts map[string]bool
	chains  map[string]bool
}

func (e *scriptEnv) reachable() reachableSet {
	r := reachableSet{
		io:      make(map[string]bool),
		tx:      make(map[string]bool),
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
		for _, tx := range ch.transforms {
			if tx.name != "" {
				r.tx[tx.name] = true
			}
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
		for _, br := range fo.branches {
			visitEndpoint(br)
		}
		for _, rt := range fo.routes {
			visitEndpoint(rt.target)
		}
		visitEndpoint(fo.defaultTo)
	}

	for _, name := range slices.Sorted(maps.Keys(e.chainDefs)) {
		ch := e.chainDefs[name]
		if ch.enabled && len(ch.from) > 0 {
			visitChain(name)
		}
	}
	return r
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
			if from.kind != kindIO {
				return fmt.Errorf("chain %q: input[%d] %q must be an io module", name, i, from.String())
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
		if ch.to != nil && ch.to.kind == kindChain {
			if target, ok := e.chainDefs[ch.to.module]; ok && !target.enabled {
				return fmt.Errorf("chain %q: output references disabled chain %q", name, ch.to.module)
			}
		}
		if len(ch.from) > 0 {
			boundChains++
		}
	}

	reach := e.reachable()
	for _, name := range slices.Sorted(maps.Keys(reach.fanOuts)) {
		fo := e.fanOutDefs[name]
		checkTarget := func(label string, ep *endpointHandle) error {
			if ep != nil && ep.kind == kindChain {
				if target, ok := e.chainDefs[ep.module]; ok && !target.enabled {
					return fmt.Errorf("fanout %q %s: references disabled chain %q", name, label, ep.module)
				}
			}
			return nil
		}
		for i, br := range fo.branches {
			if err := checkTarget(fmt.Sprintf("branch[%d]", i), br); err != nil {
				return err
			}
		}
		for i, rt := range fo.routes {
			if err := checkTarget(fmt.Sprintf("route[%d]", i), rt.target); err != nil {
				return err
			}
		}
		if err := checkTarget("default", fo.defaultTo); err != nil {
			return err
		}
	}

	if err := e.detectCycles(reach); err != nil {
		return err
	}

	if boundChains == 0 {
		return fmt.Errorf("pipeline has no enabled chains with bound inputs")
	}
	return nil
}

func (e *scriptEnv) detectCycles(reach reachableSet) error {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(reach.chains)+len(reach.fanOuts))

	downstream := func(node string) []string {
		var eps []*endpointHandle
		if ch, ok := e.chainDefs[node]; ok && ch.enabled {
			if ch.to != nil {
				eps = append(eps, ch.to)
			}
		} else if fo, ok := e.fanOutDefs[node]; ok {
			eps = append(eps, fo.branches...)
			for _, r := range fo.routes {
				eps = append(eps, r.target)
			}
			if fo.defaultTo != nil {
				eps = append(eps, fo.defaultTo)
			}
		}
		var out []string
		seen := make(map[string]bool, len(eps))
		for _, ep := range eps {
			if (ep.kind == kindChain || ep.kind == kindFanOut) && !seen[ep.module] {
				seen[ep.module] = true
				out = append(out, ep.module)
			}
		}
		return out
	}

	var dfs func(node string, path []string) error
	dfs = func(node string, path []string) error {
		state[node] = visiting
		path = append(path, node)
		for _, next := range downstream(node) {
			switch state[next] {
			case visiting:
				cycle := append(slices.Clone(path), next)
				return fmt.Errorf("cycle detected in pipeline graph: %s", strings.Join(cycle, " -> "))
			case unvisited:
				if err := dfs(next, path); err != nil {
					return err
				}
			}
		}
		state[node] = visited
		return nil
	}

	nodes := make([]string, 0, len(reach.chains)+len(reach.fanOuts))
	for name := range reach.chains {
		nodes = append(nodes, name)
	}
	for name := range reach.fanOuts {
		nodes = append(nodes, name)
	}
	slices.Sort(nodes)

	for _, n := range nodes {
		if state[n] == unvisited {
			if err := dfs(n, nil); err != nil {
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
	txInsts    map[string]module.Transformer
	chainInsts map[string]*engine.Chain
	foInsts    map[string]*engine.FanOut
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
	logger, err := NewLogger(e.logLevel)
	if err != nil {
		return nil, err
	}

	bs := &buildState{
		env:        e,
		logger:     logger,
		ioInsts:    make(map[string]any),
		txInsts:    make(map[string]module.Transformer),
		chainInsts: make(map[string]*engine.Chain),
		foInsts:    make(map[string]*engine.FanOut),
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

	if b.env.flowsEnabled && b.env.flowBuild != nil {
		tbl, err := b.env.flowBuild(b.logger)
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

	for _, name := range slices.Sorted(maps.Keys(reach.tx)) {
		def := b.env.txDefs[name]
		tx, err := def.build(b)
		if err != nil {
			return nil, fmt.Errorf("transform %q: %w", name, err)
		}
		b.txInsts[name] = tx
		b.trackCloser(tx)
	}

	for _, name := range slices.Sorted(maps.Keys(reach.chains)) {
		if _, err := b.buildChain(name); err != nil {
			return nil, err
		}
	}

	engOpts := []engine.Option{engine.WithLogger(b.logger)}
	if b.flows != nil {
		engOpts = append(engOpts, engine.WithFlowTable(b.flows))
	}
	if b.env.defaultBufSize > 0 {
		engOpts = append(engOpts, engine.WithBufferSize(b.env.defaultBufSize))
	}
	eng := engine.New(engOpts...)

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
		inputs := make([]module.Input, 0, len(ch.from))
		for _, from := range ch.from {
			in, err := b.resolveInput(from)
			if err != nil {
				return nil, fmt.Errorf("chain %q input %q: %w", name, from.String(), err)
			}
			inputs = append(inputs, in)
		}
		if ch.fanIn || len(inputs) > 1 {
			if err := eng.BindFanIn(name+"-fanin", inputs, name, ch.fanInBufSize); err != nil {
				return nil, err
			}
		} else {
			if err := eng.Bind(inputs[0], name); err != nil {
				return nil, err
			}
		}
	}

	return &Result{
		Engine:  eng,
		Flows:   b.flows,
		IO:      b.ioInsts,
		Logger:  b.logger,
		Chains:  len(reach.chains),
		closers: b.closers,
	}, nil
}

func (b *buildState) buildChain(name string) (*engine.Chain, error) {
	if existing, ok := b.chainInsts[name]; ok {
		return existing, nil
	}
	def := b.env.chainDefs[name]
	var opts []engine.ChainOption

	if len(def.transforms) > 0 {
		txs := make([]module.Transformer, 0, len(def.transforms))
		for _, h := range def.transforms {
			txs = append(txs, b.txInsts[h.name])
		}
		opts = append(opts, engine.WithTransformers(txs...))
	}
	if def.to != nil {
		out, err := b.resolveOutput(def.to)
		if err != nil {
			return nil, fmt.Errorf("chain %q output %q: %w", name, def.to.String(), err)
		}
		opts = append(opts, engine.WithOutput(out))
	}
	if !def.trackFlows {
		opts = append(opts, engine.WithFlowTracking(false))
	}

	ch, err := engine.NewChain(name, opts...)
	if err != nil {
		return nil, err
	}
	b.chainInsts[name] = ch
	return ch, nil
}

func (b *buildState) buildFanOut(name string) (*engine.FanOut, error) {
	if existing, ok := b.foInsts[name]; ok {
		return existing, nil
	}
	def := b.env.fanOutDefs[name]
	var opts []engine.FanOutOption

	bufSize := def.bufSize
	if bufSize <= 0 && b.env.defaultBufSize > 0 {
		bufSize = b.env.defaultBufSize
	}
	if bufSize > 0 {
		opts = append(opts, engine.WithFanOutBufferSize(bufSize))
	}
	opts = append(opts, engine.WithBackpressure(def.backpressure))

	switch def.mode {
	case "broadcast":
		branches := make([]module.Output, 0, len(def.branches))
		for _, br := range def.branches {
			out, err := b.resolveOutput(br)
			if err != nil {
				return nil, fmt.Errorf("fanout %q branch %q: %w", name, br.String(), err)
			}
			branches = append(branches, out)
		}
		opts = append(opts, engine.WithBranches(branches...))

	case "route":
		branches, router, err := b.buildRoutedFanOut(name, def)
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

func (b *buildState) buildRoutedFanOut(name string, def *fanOutDef) ([]module.Output, engine.RouteFunc, error) {
	var branches []module.Output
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

func (b *buildState) resolveInput(ep *endpointHandle) (module.Input, error) {
	inst, ok := b.ioInsts[ep.module]
	if !ok {
		return nil, fmt.Errorf("unknown io module %q", ep.module)
	}
	if ep.port != "" {
		ports, ok := inst.(module.InputPorts)
		if !ok {
			return nil, fmt.Errorf("io module %q does not expose named input ports", ep.module)
		}
		return ports.InputPort(ep.port)
	}
	in, ok := inst.(module.Input)
	if !ok {
		return nil, fmt.Errorf("io module %q is not an Input", ep.module)
	}
	return in, nil
}

func (b *buildState) resolveOutput(ep *endpointHandle) (module.Output, error) {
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
	if ep.port != "" {
		ports, ok := inst.(module.OutputPorts)
		if !ok {
			return nil, fmt.Errorf("io module %q does not expose named output ports", ep.module)
		}
		return ports.OutputPort(ep.port)
	}
	out, ok := inst.(module.Output)
	if !ok {
		return nil, fmt.Errorf("io module %q is not an Output", ep.module)
	}
	return out, nil
}
