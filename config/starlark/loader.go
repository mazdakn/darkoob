package starlark

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"

	"github.com/mazdakn/darkoob/config"
	"github.com/mazdakn/darkoob/internal/starutil"
)

const (
	defaultMaxSteps uint64 = 1_000_000
	maxAllowedSteps uint64 = 10_000_000
	maxScriptBytes  int64  = 4 << 20
)

func readRegularFileLimited(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%q exceeds maximum script size (%d bytes)", path, maxBytes)
	}
	return data, nil
}

// Option configures Starlark script evaluation.
type Option func(*loadOptions)

type loadOptions struct {
	vars        map[string]string
	loadDir     string
	printFn     func(string)
	maxSteps    uint64
	maxStepsSet bool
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

// WithLoadDir enables sandboxed load("module.star", ...) statements resolved
// strictly inside dir. LoadFile sets this automatically to filepath.Dir(path).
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

// LoadFile reads and evaluates a Starlark pipeline script from disk, enabling
// sandboxed load(...) statements relative to the script's directory.
func LoadFile(path string, opts ...Option) (*config.Spec, error) {
	data, err := readRegularFileLimited(path, maxScriptBytes)
	if err != nil {
		return nil, fmt.Errorf("read starlark config %q: %w", path, err)
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve path %q: %w", path, err)
	}

	allOpts := make([]Option, 0, len(opts)+1)
	allOpts = append(allOpts, WithLoadDir(filepath.Dir(absPath)))
	allOpts = append(allOpts, opts...)
	return Load(absPath, data, allOpts...)
}

// Load evaluates a Starlark pipeline script from src (string, []byte, or
// io.Reader) and returns the resulting *config.Spec IR.
func Load(filename string, src any, opts ...Option) (*config.Spec, error) {
	var lo loadOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&lo)
		}
	}

	env := &scriptEnv{
		spec:    config.NewSpec(),
		vars:    lo.vars,
		loadDir: lo.loadDir,
		cache:   make(map[string]*loadCacheEntry),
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

	maxSteps := defaultMaxSteps
	if lo.maxStepsSet {
		if lo.maxSteps == 0 || lo.maxSteps > maxAllowedSteps {
			return nil, fmt.Errorf("starlark %s: max_steps must be in [1, %d], got %d", filename, maxAllowedSteps, lo.maxSteps)
		}
		maxSteps = lo.maxSteps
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

	predeclared := env.predeclared()
	if _, err := starlark.ExecFileOptions(starutil.FileOptions(), thread, filename, src, predeclared); err != nil {
		return nil, fmt.Errorf("starlark %s: %w", filename, err)
	}

	if err := env.spec.Validate(); err != nil {
		return nil, fmt.Errorf("validate %s: %w", filename, err)
	}

	return env.spec, nil
}

type loadCacheEntry struct {
	globals starlark.StringDict
	err     error
}

type scriptEnv struct {
	spec    *config.Spec
	vars    map[string]string
	loadDir string
	cache   map[string]*loadCacheEntry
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

	// Mark in-progress to detect cyclic loads.
	e.cache[target] = nil

	data, err := readRegularFileLimited(target, maxScriptBytes)
	if err != nil {
		e.cache[target] = &loadCacheEntry{err: err}
		return nil, err
	}

	globals, err := starlark.ExecFileOptions(starutil.FileOptions(), thread, target, data, e.predeclared())
	e.cache[target] = &loadCacheEntry{globals: globals, err: err}
	return globals, err
}

func (e *scriptEnv) predeclared() starlark.StringDict {
	varsDict := starlark.NewDict(len(e.vars))
	for _, k := range slices.Sorted(maps.Keys(e.vars)) {
		_ = varsDict.SetKey(starlark.String(k), starlark.String(e.vars[k]))
	}
	varsDict.Freeze()

	ioMod := &starlarkstruct.Module{
		Name: "io",
		Members: starlark.StringDict{
			"udp_server": starlark.NewBuiltin("io.udp_server", e.moduleBuiltin("udp_server", e.registerIO)),
			"udp_client": starlark.NewBuiltin("io.udp_client", e.moduleBuiltin("udp_client", e.registerIO)),
			"afpacket":   starlark.NewBuiltin("io.afpacket", e.moduleBuiltin("afpacket", e.registerIO)),
			"file":       starlark.NewBuiltin("io.file", e.moduleBuiltin("file", e.registerIO)),
			"pcap":       starlark.NewBuiltin("io.pcap", e.moduleBuiltin("pcap", e.registerIO)),
			"tun":        starlark.NewBuiltin("io.tun", e.moduleBuiltin("tun", e.registerIO)),
			"wireguard":  starlark.NewBuiltin("io.wireguard", e.moduleBuiltin("wireguard", e.registerIO)),
			"module":     starlark.NewBuiltin("io.module", e.moduleBuiltin("", e.registerIO)),
		},
	}

	txMod := &starlarkstruct.Module{
		Name: "transform",
		Members: starlark.StringDict{
			"filter":      starlark.NewBuiltin("transform.filter", e.moduleBuiltin("filter", e.registerTransform)),
			"echo":        starlark.NewBuiltin("transform.echo", e.moduleBuiltin("echo", e.registerTransform)),
			"passthrough": starlark.NewBuiltin("transform.passthrough", e.moduleBuiltin("passthrough", e.registerTransform)),
			"module":      starlark.NewBuiltin("transform.module", e.moduleBuiltin("", e.registerTransform)),
			"inline":      starlark.NewBuiltin("transform.inline", e.builtinInlineTransform),
		},
	}

	hookMod := &starlarkstruct.Module{
		Name: "hook",
		Members: starlark.StringDict{
			"starlark": starlark.NewBuiltin("hook.starlark", e.hookBuiltin("starlark")),
			"module":   starlark.NewBuiltin("hook.module", e.hookBuiltin("")),
			"inline":   starlark.NewBuiltin("hook.inline", e.builtinInlineHook),
		},
	}

	return starlark.StringDict{
		"engine":    starlark.NewBuiltin("engine", e.builtinEngine),
		"flows":     starlark.NewBuiltin("flows", e.builtinFlows),
		"io":        ioMod,
		"transform": txMod,
		"hook":      hookMod,
		"rule":      starlark.NewBuiltin("rule", builtinRule),
		"peer":      starlark.NewBuiltin("peer", builtinRule),
		"route":     starlark.NewBuiltin("route", builtinRoute),
		"fanout":    starlark.NewBuiltin("fanout", e.builtinFanOut),
		"chain":     starlark.NewBuiltin("chain", e.builtinChain),
		"var":       starlark.NewBuiltin("var", e.builtinVar),
		"vars":      varsDict,
	}
}

func (e *scriptEnv) builtinEngine(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var defaultBufVal starlark.Value
	var logLevelVal starlark.Value
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"default_buffer_size?", &defaultBufVal,
		"log_level?", &logLevelVal,
	); err != nil {
		return nil, err
	}
	if defaultBufVal != nil && defaultBufVal != starlark.None {
		iv, ok := defaultBufVal.(starlark.Int)
		if !ok {
			return nil, fmt.Errorf("engine: default_buffer_size must be an integer, got %s", defaultBufVal.Type())
		}
		n, ok := iv.Int64()
		if !ok || n < 0 {
			return nil, fmt.Errorf("engine: default_buffer_size must be non-negative, got %s", iv.String())
		}
		e.spec.Engine.DefaultBufferSize = int(n)
	}
	if logLevelVal != nil && logLevelVal != starlark.None {
		s, ok := logLevelVal.(starlark.String)
		if !ok {
			return nil, fmt.Errorf("engine: log_level must be a string, got %s", logLevelVal.Type())
		}
		level := strings.ToLower(string(s))
		if _, err := config.ParseLogLevel(level); err != nil {
			return nil, fmt.Errorf("engine: %w", err)
		}
		e.spec.Engine.LogLevel = level
	}
	return starlark.None, nil
}

func (e *scriptEnv) builtinFlows(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if len(args) > 0 {
		return nil, fmt.Errorf("%s: unexpected positional arguments (use keyword arguments)", fn.Name())
	}
	hooks, restKwargs, err := e.extractHooksKwarg(kwargs)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", fn.Name(), err)
	}

	var (
		maxFlowsVal       starlark.Value
		defaultTimeoutVal starlark.Value
		udpTimeoutVal     starlark.Value
		tcpTimeoutVal     starlark.Value
		icmpTimeoutVal    starlark.Value
		closingTimeoutVal starlark.Value
		enabled           = true
		enabledSet        bool
	)
	for _, kv := range restKwargs {
		if string(kv[0].(starlark.String)) == "enabled" {
			enabledSet = true
		}
	}
	if err := starlark.UnpackArgs(fn.Name(), nil, restKwargs,
		"max_flows?", &maxFlowsVal,
		"default_timeout?", &defaultTimeoutVal,
		"udp_timeout?", &udpTimeoutVal,
		"tcp_timeout?", &tcpTimeoutVal,
		"icmp_timeout?", &icmpTimeoutVal,
		"closing_timeout?", &closingTimeoutVal,
		"enabled?", &enabled,
	); err != nil {
		return nil, err
	}

	if e.spec.Flows == nil {
		e.spec.Flows = &config.FlowSpec{}
	}
	fs := e.spec.Flows
	if enabledSet {
		en := enabled
		fs.Enabled = &en
	}
	if maxFlowsVal != nil && maxFlowsVal != starlark.None {
		iv, ok := maxFlowsVal.(starlark.Int)
		if !ok {
			return nil, fmt.Errorf("flows: max_flows must be an integer, got %s", maxFlowsVal.Type())
		}
		n, ok := iv.Int64()
		if !ok || n < 0 {
			return nil, fmt.Errorf("flows: max_flows must be non-negative, got %s", iv.String())
		}
		fs.MaxFlows = int(n)
	}
	parseDur := func(name string, v starlark.Value, dst *string) error {
		if v == nil || v == starlark.None {
			return nil
		}
		switch x := v.(type) {
		case starlark.String:
			s := string(x)
			if s == "" {
				return nil
			}
			d, err := time.ParseDuration(s)
			if err != nil {
				return fmt.Errorf("flows: %s: invalid duration %q: %w", name, s, err)
			}
			if d <= 0 {
				return fmt.Errorf("flows: %s must be positive, got %v", name, d)
			}
			*dst = s
			return nil
		case starlark.Int:
			const maxSec = math.MaxInt64 / int64(time.Second)
			n, ok := x.Int64()
			if !ok || n <= 0 || n > maxSec {
				return fmt.Errorf("flows: %s out of range (1..%d seconds), got %s", name, maxSec, x.String())
			}
			*dst = (time.Duration(n) * time.Second).String()
			return nil
		case starlark.Float:
			const maxSec = float64(math.MaxInt64 / int64(time.Second))
			f := float64(x)
			if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 || f > maxSec {
				return fmt.Errorf("flows: %s invalid duration %v", name, f)
			}
			d := time.Duration(f * float64(time.Second))
			if d <= 0 {
				return fmt.Errorf("flows: %s must be at least 1ns, got %v", name, f)
			}
			*dst = d.String()
			return nil
		default:
			return fmt.Errorf("flows: %s must be a duration string or seconds, got %s", name, v.Type())
		}
	}
	if err := parseDur("default_timeout", defaultTimeoutVal, &fs.DefaultTimeout); err != nil {
		return nil, err
	}
	if err := parseDur("udp_timeout", udpTimeoutVal, &fs.UDPTimeout); err != nil {
		return nil, err
	}
	if err := parseDur("tcp_timeout", tcpTimeoutVal, &fs.TCPTimeout); err != nil {
		return nil, err
	}
	if err := parseDur("icmp_timeout", icmpTimeoutVal, &fs.ICMPTimeout); err != nil {
		return nil, err
	}
	if err := parseDur("closing_timeout", closingTimeoutVal, &fs.ClosingTimeout); err != nil {
		return nil, err
	}
	if len(hooks) > 0 {
		if fs.Hooks == nil {
			fs.Hooks = make(map[string][]config.ModuleRef, len(hooks))
		}
		for ev, refs := range hooks {
			fs.Hooks[ev] = append(fs.Hooks[ev], refs...)
		}
	}
	return starlark.None, nil
}

func (e *scriptEnv) builtinVar(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name string
	var defVal starlark.Value
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "name", &name, "default?", &defVal); err != nil {
		return nil, err
	}
	if v, ok := e.vars[name]; ok {
		return starlark.String(v), nil
	}
	if defVal != nil {
		return defVal, nil
	}
	return nil, fmt.Errorf("var %q is not set and has no default", name)
}

type starlarkBuiltinFn = func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error)

func (e *scriptEnv) unpackModuleKwargs(fnName, label string, kwargs []starlark.Tuple) (map[string]any, map[string][]config.ModuleRef, error) {
	hooks, cfgKwargs, err := e.extractHooksKwarg(kwargs)
	if err != nil {
		return nil, nil, fmt.Errorf("%s(%q): %w", fnName, label, err)
	}
	cfg, err := kwargsToMap(cfgKwargs)
	if err != nil {
		return nil, nil, fmt.Errorf("%s(%q): %w", fnName, label, err)
	}
	return cfg, hooks, nil
}

func (e *scriptEnv) unpackHookKwargs(fnName, label, typeName string, kwargs []starlark.Tuple) (map[string]any, error) {
	cfg, err := kwargsToMap(kwargs)
	if err != nil {
		return nil, fmt.Errorf("%s(%q): %w", fnName, label, err)
	}
	if isFileAwareHookType(typeName) {
		if err := e.resolveFileField(cfg); err != nil {
			return nil, fmt.Errorf("%s(%q): %w", fnName, label, err)
		}
	}
	return cfg, nil
}

func extractModuleHeader(fnName, fixedType string, args starlark.Tuple, kwargs []starlark.Tuple) (name, typeName string, rest []starlark.Tuple, err error) {
	if fixedType != "" {
		vals, restKwargs, err := extractRequiredStringArgs(fnName, args, kwargs, "name")
		if err != nil {
			return "", "", nil, err
		}
		return vals[0], fixedType, restKwargs, nil
	}
	vals, restKwargs, err := extractRequiredStringArgs(fnName, args, kwargs, "name", "type")
	if err != nil {
		return "", "", nil, err
	}
	return vals[0], vals[1], restKwargs, nil
}

func (e *scriptEnv) moduleBuiltin(
	fixedType string,
	register func(name, typeName string, cfg map[string]any, hooks map[string][]config.ModuleRef) (starlark.Value, error),
) starlarkBuiltinFn {
	return func(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		name, typeName, restKwargs, err := extractModuleHeader(fn.Name(), fixedType, args, kwargs)
		if err != nil {
			return nil, err
		}
		cfg, hooks, err := e.unpackModuleKwargs(fn.Name(), name, restKwargs)
		if err != nil {
			return nil, err
		}
		return register(name, typeName, cfg, hooks)
	}
}

func registerModuleSpec(dst map[string]config.ModuleSpec, kind, name, typeName string, cfg map[string]any, hooks map[string][]config.ModuleRef) error {
	if name == "" {
		return fmt.Errorf("%s name must not be empty", kind)
	}
	if typeName == "" {
		return fmt.Errorf("%s %q: type must not be empty", kind, name)
	}
	if _, exists := dst[name]; exists {
		return fmt.Errorf("%s %q is already defined", kind, name)
	}
	dst[name] = config.ModuleSpec{
		Type:   typeName,
		Config: cfg,
		Hooks:  hooks,
	}
	return nil
}

func (e *scriptEnv) registerIO(name, typeName string, cfg map[string]any, hooks map[string][]config.ModuleRef) (starlark.Value, error) {
	if err := registerModuleSpec(e.spec.IO, "io", name, typeName, cfg, hooks); err != nil {
		return nil, err
	}
	return &endpointHandle{
		ref:  config.EndpointRef{Module: name},
		kind: kindIO,
	}, nil
}

func isFileAwareHookType(typeName string) bool {
	return typeName == "starlark"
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
		// Reject dangling symlinks rather than letting a broken symlink pointing
		// outside the config directory slip past lexical checks.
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

func (e *scriptEnv) resolveFileField(cfg map[string]any) error {
	rawFile, ok := cfg["file"]
	if !ok || rawFile == nil {
		return nil
	}
	fileStr, ok := rawFile.(string)
	if !ok {
		return fmt.Errorf("file must be a string")
	}
	resolved, err := e.resolveSandboxedPath(fileStr)
	if err != nil {
		return err
	}
	cfg["file"] = resolved
	return nil
}

func (e *scriptEnv) builtinInlineTransform(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	vals, restKwargs, err := extractRequiredStringArgs(fn.Name(), args, kwargs, "type")
	if err != nil {
		return nil, err
	}
	typeName := vals[0]
	if typeName == "" {
		return nil, fmt.Errorf("%s: type must not be empty", fn.Name())
	}
	cfg, hooks, err := e.unpackModuleKwargs(fn.Name(), typeName, restKwargs)
	if err != nil {
		return nil, err
	}
	return &moduleRefHandle{
		kind: "transform",
		ref: config.ModuleRef{
			Inline: &config.ModuleSpec{
				Type:   typeName,
				Config: cfg,
				Hooks:  hooks,
			},
		},
	}, nil
}

func (e *scriptEnv) registerTransform(name, typeName string, cfg map[string]any, hooks map[string][]config.ModuleRef) (starlark.Value, error) {
	if err := registerModuleSpec(e.spec.Transforms, "transform", name, typeName, cfg, hooks); err != nil {
		return nil, err
	}
	return &moduleRefHandle{
		kind: "transform",
		ref:  config.ModuleRef{Ref: name},
	}, nil
}

func (e *scriptEnv) hookBuiltin(fixedType string) starlarkBuiltinFn {
	return func(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		name, typeName, restKwargs, err := extractModuleHeader(fn.Name(), fixedType, args, kwargs)
		if err != nil {
			return nil, err
		}
		cfg, err := e.unpackHookKwargs(fn.Name(), name, typeName, restKwargs)
		if err != nil {
			return nil, err
		}
		if err := registerModuleSpec(e.spec.Hooks, "hook", name, typeName, cfg, nil); err != nil {
			return nil, err
		}
		return &moduleRefHandle{
			kind: "hook",
			ref:  config.ModuleRef{Ref: name},
		}, nil
	}
}

func (e *scriptEnv) builtinInlineHook(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	vals, restKwargs, err := extractRequiredStringArgs(fn.Name(), args, kwargs, "type")
	if err != nil {
		return nil, err
	}
	typeName := vals[0]
	if typeName == "" {
		return nil, fmt.Errorf("%s: type must not be empty", fn.Name())
	}
	cfg, err := e.unpackHookKwargs(fn.Name(), typeName, typeName, restKwargs)
	if err != nil {
		return nil, err
	}
	return &moduleRefHandle{
		kind: "hook",
		ref: config.ModuleRef{
			Inline: &config.ModuleSpec{
				Type:   typeName,
				Config: cfg,
			},
		},
	}, nil
}

func (e *scriptEnv) extractHooksKwarg(kwargs []starlark.Tuple) (map[string][]config.ModuleRef, []starlark.Tuple, error) {
	var hooksVal starlark.Value
	var rest []starlark.Tuple
	for _, kv := range kwargs {
		k := string(kv[0].(starlark.String))
		if k == "hooks" {
			hooksVal = kv[1]
			continue
		}
		rest = append(rest, kv)
	}
	if hooksVal == nil || hooksVal == starlark.None {
		return nil, rest, nil
	}
	d, ok := hooksVal.(*starlark.Dict)
	if !ok {
		return nil, nil, fmt.Errorf("hooks must be a dict mapping event names to hook(s), got %s", hooksVal.Type())
	}
	if d.Len() == 0 {
		return nil, rest, nil
	}

	out := make(map[string][]config.ModuleRef, d.Len())
	for _, item := range d.Items() {
		evKey, ok := item[0].(starlark.String)
		if !ok {
			return nil, nil, fmt.Errorf("hooks keys must be strings, got %s", item[0].Type())
		}
		event := string(evKey)
		if event == "" {
			return nil, nil, fmt.Errorf("hooks event name must not be empty")
		}
		refs, err := e.unpackHookList(item[1])
		if err != nil {
			return nil, nil, fmt.Errorf("hooks[%q]: %w", event, err)
		}
		out[event] = refs
	}
	return out, rest, nil
}

func (e *scriptEnv) unpackHookList(v starlark.Value) ([]config.ModuleRef, error) {
	return unpackSequence(v, true, "hook or list of hooks", func(item starlark.Value) (config.ModuleRef, error) {
		ref, err := toModuleRef(item, "hook")
		if err != nil {
			return config.ModuleRef{}, err
		}
		// Raw inline dicts bypass hook.inline, so resolve sandboxed file paths here.
		if _, isDict := item.(*starlark.Dict); isDict && ref.Inline != nil &&
			isFileAwareHookType(ref.Inline.Type) {
			if err := e.resolveFileField(ref.Inline.Config); err != nil {
				return config.ModuleRef{}, err
			}
		}
		return ref, nil
	})
}

func builtinRule(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if len(args) > 0 {
		return nil, fmt.Errorf("%s: unexpected positional arguments (use keyword arguments)", fn.Name())
	}
	d := starlark.NewDict(len(kwargs))
	for _, kv := range kwargs {
		if err := d.SetKey(kv[0], kv[1]); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func builtinRoute(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	vals, restKwargs, err := extractRequiredArgs(fn.Name(), args, kwargs, "to")
	if err != nil {
		return nil, err
	}

	var routeName string
	var matchKwargs []starlark.Tuple
	for _, kv := range restKwargs {
		if string(kv[0].(starlark.String)) == "name" {
			s, ok := kv[1].(starlark.String)
			if !ok {
				return nil, fmt.Errorf("%s: name must be a string, got %s", fn.Name(), kv[1].Type())
			}
			routeName = string(s)
			continue
		}
		matchKwargs = append(matchKwargs, kv)
	}

	toRef, err := toEndpointRef(vals[0])
	if err != nil {
		return nil, fmt.Errorf("%s: to: %w", fn.Name(), err)
	}
	matchMap, err := kwargsToMap(matchKwargs)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", fn.Name(), err)
	}

	return &routeHandle{
		spec: config.RouteSpec{
			Name:  routeName,
			Match: matchMap,
			To:    toRef,
		},
	}, nil
}

func (e *scriptEnv) builtinFanOut(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name         string
		mode         string
		bufferSize   int
		backpressure string
		branchesVal  starlark.Value
		routesVal    starlark.Value
		defaultVal   starlark.Value
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"mode?", &mode,
		"buffer_size?", &bufferSize,
		"backpressure?", &backpressure,
		"branches?", &branchesVal,
		"routes?", &routesVal,
		"default?", &defaultVal,
	); err != nil {
		return nil, err
	}

	if name == "" {
		return nil, fmt.Errorf("fanout name must not be empty")
	}
	if _, exists := e.spec.FanOuts[name]; exists {
		return nil, fmt.Errorf("fanout %q is already defined", name)
	}

	fs := config.FanOutSpec{
		Mode:         mode,
		BufferSize:   bufferSize,
		Backpressure: backpressure,
	}

	if branchesVal != nil && branchesVal != starlark.None {
		refs, err := unpackEndpointList(branchesVal)
		if err != nil {
			return nil, fmt.Errorf("fanout %q branches: %w", name, err)
		}
		fs.Branches = refs
	}

	if routesVal != nil && routesVal != starlark.None {
		routes, err := unpackRouteList(routesVal)
		if err != nil {
			return nil, fmt.Errorf("fanout %q routes: %w", name, err)
		}
		fs.Routes = routes
		if fs.Mode == "" {
			fs.Mode = config.FanOutModeRoute
		}
	}

	if defaultVal != nil && defaultVal != starlark.None {
		ref, err := toEndpointRef(defaultVal)
		if err != nil {
			return nil, fmt.Errorf("fanout %q default: %w", name, err)
		}
		fs.Default = &ref
		if fs.Mode == "" {
			fs.Mode = config.FanOutModeRoute
		}
	}

	e.spec.FanOuts[name] = fs
	return &endpointHandle{
		ref:  config.EndpointRef{Module: name},
		kind: kindFanOut,
	}, nil
}

func (e *scriptEnv) builtinChain(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var (
		name          string
		inputVal      starlark.Value
		inputsVal     starlark.Value
		transformsVal starlark.Value
		outputVal     starlark.Value
		fanIn         bool
		bufferSize    int
		enabled       = true
		trackFlows    = true
	)
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
		"name", &name,
		"input?", &inputVal,
		"inputs?", &inputsVal,
		"transforms?", &transformsVal,
		"output?", &outputVal,
		"fan_in?", &fanIn,
		"buffer_size?", &bufferSize,
		"enabled?", &enabled,
		"track_flows?", &trackFlows,
	); err != nil {
		return nil, err
	}

	if name == "" {
		return nil, fmt.Errorf("chain name must not be empty")
	}
	if _, exists := e.spec.Chains[name]; exists {
		return nil, fmt.Errorf("chain %q is already defined", name)
	}
	if inputVal != nil && inputVal != starlark.None && inputsVal != nil && inputsVal != starlark.None {
		return nil, fmt.Errorf("chain %q: specify either input or inputs, not both", name)
	}

	cs := config.ChainSpec{
		FanIn:           fanIn,
		FanInBufferSize: bufferSize,
	}
	if !enabled {
		f := false
		cs.Enabled = &f
	}
	if !trackFlows {
		f := false
		cs.TrackFlows = &f
	}

	if inputVal != nil && inputVal != starlark.None {
		ref, err := toEndpointRef(inputVal)
		if err != nil {
			return nil, fmt.Errorf("chain %q input: %w", name, err)
		}
		cs.From = []config.EndpointRef{ref}
	} else if inputsVal != nil && inputsVal != starlark.None {
		refs, err := unpackEndpointList(inputsVal)
		if err != nil {
			return nil, fmt.Errorf("chain %q inputs: %w", name, err)
		}
		cs.From = refs
	}

	if transformsVal != nil && transformsVal != starlark.None {
		txs, err := unpackTransformList(transformsVal)
		if err != nil {
			return nil, fmt.Errorf("chain %q transforms: %w", name, err)
		}
		cs.Transforms = txs
	}

	if outputVal != nil && outputVal != starlark.None {
		ref, err := toEndpointRef(outputVal)
		if err != nil {
			return nil, fmt.Errorf("chain %q output: %w", name, err)
		}
		cs.To = &ref
	}

	e.spec.Chains[name] = cs
	return &endpointHandle{
		ref:  config.EndpointRef{Module: name},
		kind: kindChain,
	}, nil
}

func extractRequiredArgs(fnName string, args starlark.Tuple, kwargs []starlark.Tuple, names ...string) ([]starlark.Value, []starlark.Tuple, error) {
	if len(args) > len(names) {
		return nil, nil, fmt.Errorf("%s: got %d positional arguments, want at most %d (%s)", fnName, len(args), len(names), strings.Join(names, ", "))
	}

	vals := make([]starlark.Value, len(names))
	found := make([]bool, len(names))
	for i, arg := range args {
		vals[i] = arg
		found[i] = true
	}

	var rest []starlark.Tuple
	for _, kv := range kwargs {
		k := string(kv[0].(starlark.String))
		if idx := slices.Index(names, k); idx >= 0 {
			if found[idx] {
				return nil, nil, fmt.Errorf("%s: duplicate argument %q", fnName, k)
			}
			vals[idx] = kv[1]
			found[idx] = true
			continue
		}
		rest = append(rest, kv)
	}

	for i, name := range names {
		if !found[i] {
			return nil, nil, fmt.Errorf("%s: missing required argument %q", fnName, name)
		}
	}
	return vals, rest, nil
}

func extractRequiredStringArgs(fnName string, args starlark.Tuple, kwargs []starlark.Tuple, names ...string) ([]string, []starlark.Tuple, error) {
	vals, rest, err := extractRequiredArgs(fnName, args, kwargs, names...)
	if err != nil {
		return nil, nil, err
	}
	out := make([]string, len(names))
	for i, v := range vals {
		s, ok := v.(starlark.String)
		if !ok {
			return nil, nil, fmt.Errorf("%s: %s must be a string, got %s", fnName, names[i], v.Type())
		}
		out[i] = string(s)
	}
	return out, rest, nil
}

func unpackSequence[T any](v starlark.Value, allowSingle bool, expected string, parse func(starlark.Value) (T, error)) ([]T, error) {
	switch x := v.(type) {
	case *starlark.List:
		out := make([]T, x.Len())
		for i := range x.Len() {
			elem, err := parse(x.Index(i))
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out[i] = elem
		}
		return out, nil
	case starlark.Tuple:
		out := make([]T, len(x))
		for i, item := range x {
			elem, err := parse(item)
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out[i] = elem
		}
		return out, nil
	default:
		if !allowSingle {
			return nil, fmt.Errorf("expected %s, got %s", expected, v.Type())
		}
		elem, err := parse(v)
		if err != nil {
			return nil, err
		}
		return []T{elem}, nil
	}
}

func unpackEndpointList(v starlark.Value) ([]config.EndpointRef, error) {
	return unpackSequence(v, true, "endpoint or list of endpoints", toEndpointRef)
}

func unpackTransformList(v starlark.Value) ([]config.ModuleRef, error) {
	return unpackSequence(v, true, "transform or list of transforms", func(item starlark.Value) (config.ModuleRef, error) {
		return toModuleRef(item, "transform")
	})
}

func unpackRouteList(v starlark.Value) ([]config.RouteSpec, error) {
	return unpackSequence(v, false, "list of routes", func(item starlark.Value) (config.RouteSpec, error) {
		switch r := item.(type) {
		case *routeHandle:
			return r.spec, nil
		case *starlark.Dict:
			goVal, err := starlarkToGo(r)
			if err != nil {
				return config.RouteSpec{}, err
			}
			m := goVal.(map[string]any)
			toStr, _ := m["to"].(string)
			if toStr == "" {
				return config.RouteSpec{}, fmt.Errorf("route dict missing required field %q", "to")
			}
			toRef, err := config.ParseEndpointRef(toStr)
			if err != nil {
				return config.RouteSpec{}, err
			}
			var name string
			if rawName, hasName := m["name"]; hasName && rawName != nil {
				s, ok := rawName.(string)
				if !ok {
					return config.RouteSpec{}, fmt.Errorf("route dict \"name\" must be a string, got %T", rawName)
				}
				name = s
			}
			var match map[string]any
			if rawMatch, hasMatch := m["match"]; hasMatch && rawMatch != nil {
				nested, ok := rawMatch.(map[string]any)
				if !ok {
					return config.RouteSpec{}, fmt.Errorf("route dict \"match\" must be a dict, got %T", rawMatch)
				}
				for k := range m {
					if k != "to" && k != "name" && k != "match" {
						return config.RouteSpec{}, fmt.Errorf("route dict cannot mix \"match\" with top-level key %q", k)
					}
				}
				match = nested
			} else {
				match = make(map[string]any)
				for k, val := range m {
					if k == "to" || k == "name" || k == "match" {
						continue
					}
					match[k] = val
				}
			}
			return config.RouteSpec{Name: name, Match: match, To: toRef}, nil
		default:
			return config.RouteSpec{}, fmt.Errorf("expected route(...) or dict, got %s", item.Type())
		}
	})
}
