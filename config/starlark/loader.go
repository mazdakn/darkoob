package starlark

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
	"go.starlark.net/syntax"

	"github.com/mazdakn/darkoob/config"
)

const defaultMaxSteps uint64 = 1_000_000

// Option configures Starlark script evaluation.
type Option func(*loadOptions)

type loadOptions struct {
	maxSteps uint64
	vars     map[string]string
	loadDir  string
	printFn  func(string)
	validate bool
}

// WithMaxSteps sets the maximum Starlark execution steps before aborting.
// Defaults to 1,000,000. Pass 0 to disable the step limit.
func WithMaxSteps(steps uint64) Option {
	return func(o *loadOptions) {
		o.maxSteps = steps
	}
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

// WithValidate controls whether Load/LoadFile calls spec.Validate() before
// returning. Defaults to true.
func WithValidate(enabled bool) Option {
	return func(o *loadOptions) {
		o.validate = enabled
	}
}

// LoadFile reads and evaluates a Starlark pipeline script from disk, enabling
// sandboxed load(...) statements relative to the script's directory.
func LoadFile(path string, opts ...Option) (*config.Spec, error) {
	data, err := os.ReadFile(path)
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
	lo := loadOptions{
		maxSteps: defaultMaxSteps,
		validate: true,
	}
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

	thread := &starlark.Thread{
		Name: filename,
		Print: func(_ *starlark.Thread, msg string) {
			if lo.printFn != nil {
				lo.printFn(msg)
			}
		},
		Load: env.loadModule,
	}
	if lo.maxSteps > 0 {
		thread.SetMaxExecutionSteps(lo.maxSteps)
	}

	predeclared := env.predeclared()
	if _, err := starlark.ExecFileOptions(starlarkFileOptions(), thread, filename, src, predeclared); err != nil {
		return nil, fmt.Errorf("starlark %s: %w", filename, err)
	}

	if lo.validate {
		if err := env.spec.Validate(); err != nil {
			return nil, fmt.Errorf("validate %s: %w", filename, err)
		}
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

	data, err := os.ReadFile(target)
	if err != nil {
		e.cache[target] = &loadCacheEntry{err: err}
		return nil, err
	}

	globals, err := starlark.ExecFileOptions(starlarkFileOptions(), thread, target, data, e.predeclared())
	e.cache[target] = &loadCacheEntry{globals: globals, err: err}
	return globals, err
}

func starlarkFileOptions() *syntax.FileOptions {
	return &syntax.FileOptions{
		Set:             true,
		TopLevelControl: true,
		GlobalReassign:  true,
		While:           false,
		Recursion:       false,
	}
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
			"udp_server": starlark.NewBuiltin("io.udp_server", e.builtinTypedIO("udp_server")),
			"udp_client": starlark.NewBuiltin("io.udp_client", e.builtinTypedIO("udp_client")),
			"afpacket":   starlark.NewBuiltin("io.afpacket", e.builtinTypedIO("afpacket")),
			"pcap":       starlark.NewBuiltin("io.pcap", e.builtinTypedIO("pcap")),
			"tun":        starlark.NewBuiltin("io.tun", e.builtinTypedIO("tun")),
			"wireguard":  starlark.NewBuiltin("io.wireguard", e.builtinTypedIO("wireguard")),
			"module":     starlark.NewBuiltin("io.module", e.builtinGenericIO),
		},
	}

	txMod := &starlarkstruct.Module{
		Name: "transform",
		Members: starlark.StringDict{
			"filter":      starlark.NewBuiltin("transform.filter", e.builtinTypedTransform("filter")),
			"echo":        starlark.NewBuiltin("transform.echo", e.builtinTypedTransform("echo")),
			"passthrough": starlark.NewBuiltin("transform.passthrough", e.builtinTypedTransform("passthrough")),
			"module":      starlark.NewBuiltin("transform.module", e.builtinGenericTransform),
			"inline":      starlark.NewBuiltin("transform.inline", e.builtinInlineTransform),
		},
	}

	hookMod := &starlarkstruct.Module{
		Name: "hook",
		Members: starlark.StringDict{
			"starlark": starlark.NewBuiltin("hook.starlark", e.builtinFileAwareHook("starlark")),
			"wasm":     starlark.NewBuiltin("hook.wasm", e.builtinFileAwareHook("wasm")),
			"module":   starlark.NewBuiltin("hook.module", e.builtinGenericHook),
			"inline":   starlark.NewBuiltin("hook.inline", e.builtinInlineHook),
		},
	}

	return starlark.StringDict{
		"engine":    starlark.NewBuiltin("engine", e.builtinEngine),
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
	var defaultBuf int
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "default_buffer_size?", &defaultBuf); err != nil {
		return nil, err
	}
	if defaultBuf < 0 {
		return nil, fmt.Errorf("engine: default_buffer_size must be non-negative, got %d", defaultBuf)
	}
	e.spec.Engine.DefaultBufferSize = defaultBuf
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

func (e *scriptEnv) builtinTypedIO(typeName string) func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
	return func(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		name, restKwargs, err := extractNameArg(fn.Name(), args, kwargs)
		if err != nil {
			return nil, err
		}
		hooks, cfgKwargs, err := e.extractHooksKwarg(restKwargs)
		if err != nil {
			return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
		}
		cfg, err := kwargsToMap(cfgKwargs)
		if err != nil {
			return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
		}
		return e.registerIO(name, typeName, cfg, hooks)
	}
}

func (e *scriptEnv) builtinGenericIO(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	name, typeName, restKwargs, err := extractNameAndTypeArgs(fn.Name(), args, kwargs)
	if err != nil {
		return nil, err
	}
	hooks, cfgKwargs, err := e.extractHooksKwarg(restKwargs)
	if err != nil {
		return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
	}
	cfg, err := kwargsToMap(cfgKwargs)
	if err != nil {
		return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
	}
	return e.registerIO(name, typeName, cfg, hooks)
}

func (e *scriptEnv) registerIO(name, typeName string, cfg map[string]any, hooks map[string][]config.HookRef) (starlark.Value, error) {
	if name == "" {
		return nil, fmt.Errorf("io name must not be empty")
	}
	if typeName == "" {
		return nil, fmt.Errorf("io %q: type must not be empty", name)
	}
	if _, exists := e.spec.IO[name]; exists {
		return nil, fmt.Errorf("io %q is already defined", name)
	}
	e.spec.IO[name] = config.ModuleSpec{
		Type:   typeName,
		Config: cfg,
		Hooks:  hooks,
	}
	return &endpointHandle{
		ref:  config.EndpointRef{Module: name},
		kind: kindIO,
	}, nil
}

func isFileAwareHookType(typeName string) bool {
	return typeName == "starlark" || typeName == "wasm"
}

func isPathWithinDir(dir, target string) bool {
	rel, err := filepath.Rel(dir, target)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func evalSymlinksAllowMissing(path string) (string, error) {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	// Reject dangling symlinks rather than letting a broken symlink pointing
	// outside the config directory slip past lexical checks.
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("dangling symlink %q", path)
	}

	var tail []string
	cur := path
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(path), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent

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

func (e *scriptEnv) builtinTypedTransform(typeName string) func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
	return func(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		name, restKwargs, err := extractNameArg(fn.Name(), args, kwargs)
		if err != nil {
			return nil, err
		}
		hooks, cfgKwargs, err := e.extractHooksKwarg(restKwargs)
		if err != nil {
			return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
		}
		cfg, err := kwargsToMap(cfgKwargs)
		if err != nil {
			return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
		}
		return e.registerTransform(name, typeName, cfg, hooks)
	}
}

func (e *scriptEnv) builtinGenericTransform(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	name, typeName, restKwargs, err := extractNameAndTypeArgs(fn.Name(), args, kwargs)
	if err != nil {
		return nil, err
	}
	hooks, cfgKwargs, err := e.extractHooksKwarg(restKwargs)
	if err != nil {
		return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
	}
	cfg, err := kwargsToMap(cfgKwargs)
	if err != nil {
		return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
	}
	return e.registerTransform(name, typeName, cfg, hooks)
}

func (e *scriptEnv) builtinInlineTransform(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	typeName, restKwargs, err := extractSingleStringArg(fn.Name(), "type", args, kwargs)
	if err != nil {
		return nil, err
	}
	if typeName == "" {
		return nil, fmt.Errorf("%s: type must not be empty", fn.Name())
	}
	hooks, cfgKwargs, err := e.extractHooksKwarg(restKwargs)
	if err != nil {
		return nil, fmt.Errorf("%s(%q): %w", fn.Name(), typeName, err)
	}
	cfg, err := kwargsToMap(cfgKwargs)
	if err != nil {
		return nil, fmt.Errorf("%s(%q): %w", fn.Name(), typeName, err)
	}
	return &transformHandle{
		ref: config.TransformRef{
			Inline: &config.ModuleSpec{
				Type:   typeName,
				Config: cfg,
				Hooks:  hooks,
			},
		},
	}, nil
}

func (e *scriptEnv) registerTransform(name, typeName string, cfg map[string]any, hooks map[string][]config.HookRef) (starlark.Value, error) {
	if name == "" {
		return nil, fmt.Errorf("transform name must not be empty")
	}
	if typeName == "" {
		return nil, fmt.Errorf("transform %q: type must not be empty", name)
	}
	if _, exists := e.spec.Transforms[name]; exists {
		return nil, fmt.Errorf("transform %q is already defined", name)
	}
	e.spec.Transforms[name] = config.ModuleSpec{
		Type:   typeName,
		Config: cfg,
		Hooks:  hooks,
	}
	return &transformHandle{
		ref: config.TransformRef{Ref: name},
	}, nil
}

func (e *scriptEnv) builtinFileAwareHook(typeName string) func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
	return func(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		name, restKwargs, err := extractNameArg(fn.Name(), args, kwargs)
		if err != nil {
			return nil, err
		}
		cfg, err := kwargsToMap(restKwargs)
		if err != nil {
			return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
		}
		if err := e.resolveFileField(cfg); err != nil {
			return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
		}
		return e.registerHook(name, typeName, cfg)
	}
}

func (e *scriptEnv) builtinGenericHook(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	name, typeName, restKwargs, err := extractNameAndTypeArgs(fn.Name(), args, kwargs)
	if err != nil {
		return nil, err
	}
	cfg, err := kwargsToMap(restKwargs)
	if err != nil {
		return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
	}
	if isFileAwareHookType(typeName) {
		if err := e.resolveFileField(cfg); err != nil {
			return nil, fmt.Errorf("%s(%q): %w", fn.Name(), name, err)
		}
	}
	return e.registerHook(name, typeName, cfg)
}

func (e *scriptEnv) builtinInlineHook(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	typeName, restKwargs, err := extractSingleStringArg(fn.Name(), "type", args, kwargs)
	if err != nil {
		return nil, err
	}
	if typeName == "" {
		return nil, fmt.Errorf("%s: type must not be empty", fn.Name())
	}
	cfg, err := kwargsToMap(restKwargs)
	if err != nil {
		return nil, fmt.Errorf("%s(%q): %w", fn.Name(), typeName, err)
	}
	if isFileAwareHookType(typeName) {
		if err := e.resolveFileField(cfg); err != nil {
			return nil, fmt.Errorf("%s(%q): %w", fn.Name(), typeName, err)
		}
	}
	return &hookHandle{
		ref: config.HookRef{
			Inline: &config.ModuleSpec{
				Type:   typeName,
				Config: cfg,
			},
		},
	}, nil
}

func (e *scriptEnv) registerHook(name, typeName string, cfg map[string]any) (starlark.Value, error) {
	if name == "" {
		return nil, fmt.Errorf("hook name must not be empty")
	}
	if typeName == "" {
		return nil, fmt.Errorf("hook %q: type must not be empty", name)
	}
	if _, exists := e.spec.Hooks[name]; exists {
		return nil, fmt.Errorf("hook %q is already defined", name)
	}
	e.spec.Hooks[name] = config.ModuleSpec{
		Type:   typeName,
		Config: cfg,
	}
	return &hookHandle{
		ref: config.HookRef{Ref: name},
	}, nil
}

func (e *scriptEnv) extractHooksKwarg(kwargs []starlark.Tuple) (map[string][]config.HookRef, []starlark.Tuple, error) {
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

	out := make(map[string][]config.HookRef, d.Len())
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

func (e *scriptEnv) unpackHookList(v starlark.Value) ([]config.HookRef, error) {
	unpackOne := func(item starlark.Value) (config.HookRef, error) {
		ref, err := toHookRef(item)
		if err != nil {
			return config.HookRef{}, err
		}
		// Raw inline dicts bypass hook.inline, so resolve sandboxed file paths here.
		if _, isDict := item.(*starlark.Dict); isDict && ref.Inline != nil &&
			isFileAwareHookType(ref.Inline.Type) {
			if err := e.resolveFileField(ref.Inline.Config); err != nil {
				return config.HookRef{}, err
			}
		}
		return ref, nil
	}

	switch x := v.(type) {
	case *hookHandle, starlark.String, *starlark.Dict:
		ref, err := unpackOne(x)
		if err != nil {
			return nil, err
		}
		return []config.HookRef{ref}, nil
	case *starlark.List:
		out := make([]config.HookRef, x.Len())
		for i := range x.Len() {
			ref, err := unpackOne(x.Index(i))
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out[i] = ref
		}
		return out, nil
	case starlark.Tuple:
		out := make([]config.HookRef, len(x))
		for i, item := range x {
			ref, err := unpackOne(item)
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out[i] = ref
		}
		return out, nil
	default:
		return nil, fmt.Errorf("expected hook or list of hooks, got %s", v.Type())
	}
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
	var toVal starlark.Value
	var routeName string
	var matchKwargs []starlark.Tuple

	if len(args) > 1 {
		return nil, fmt.Errorf("%s: got %d positional arguments, want at most 1 (to)", fn.Name(), len(args))
	}
	if len(args) == 1 {
		toVal = args[0]
	}

	for _, kv := range kwargs {
		k := string(kv[0].(starlark.String))
		switch k {
		case "to":
			if toVal != nil {
				return nil, fmt.Errorf("%s: duplicate argument %q", fn.Name(), "to")
			}
			toVal = kv[1]
		case "name":
			s, ok := kv[1].(starlark.String)
			if !ok {
				return nil, fmt.Errorf("%s: name must be a string, got %s", fn.Name(), kv[1].Type())
			}
			routeName = string(s)
		default:
			matchKwargs = append(matchKwargs, kv)
		}
	}

	if toVal == nil {
		return nil, fmt.Errorf("%s: missing required argument %q", fn.Name(), "to")
	}
	toRef, err := toEndpointRef(toVal)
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

func extractNameArg(fnName string, args starlark.Tuple, kwargs []starlark.Tuple) (string, []starlark.Tuple, error) {
	return extractSingleStringArg(fnName, "name", args, kwargs)
}

func extractSingleStringArg(fnName, argName string, args starlark.Tuple, kwargs []starlark.Tuple) (string, []starlark.Tuple, error) {
	var val string
	var found bool

	if len(args) > 1 {
		return "", nil, fmt.Errorf("%s: got %d positional arguments, want at most 1 (%s)", fnName, len(args), argName)
	}
	if len(args) == 1 {
		s, ok := args[0].(starlark.String)
		if !ok {
			return "", nil, fmt.Errorf("%s: %s must be a string, got %s", fnName, argName, args[0].Type())
		}
		val = string(s)
		found = true
	}

	var rest []starlark.Tuple
	for _, kv := range kwargs {
		k := string(kv[0].(starlark.String))
		if k == argName {
			if found {
				return "", nil, fmt.Errorf("%s: duplicate argument %q", fnName, argName)
			}
			s, ok := kv[1].(starlark.String)
			if !ok {
				return "", nil, fmt.Errorf("%s: %s must be a string, got %s", fnName, argName, kv[1].Type())
			}
			val = string(s)
			found = true
			continue
		}
		rest = append(rest, kv)
	}
	if !found {
		return "", nil, fmt.Errorf("%s: missing required argument %q", fnName, argName)
	}
	return val, rest, nil
}

func extractNameAndTypeArgs(fnName string, args starlark.Tuple, kwargs []starlark.Tuple) (string, string, []starlark.Tuple, error) {
	var name, typeName string
	var hasName, hasType bool

	if len(args) > 2 {
		return "", "", nil, fmt.Errorf("%s: got %d positional arguments, want at most 2 (name, type)", fnName, len(args))
	}
	if len(args) >= 1 {
		s, ok := args[0].(starlark.String)
		if !ok {
			return "", "", nil, fmt.Errorf("%s: name must be a string, got %s", fnName, args[0].Type())
		}
		name = string(s)
		hasName = true
	}
	if len(args) == 2 {
		s, ok := args[1].(starlark.String)
		if !ok {
			return "", "", nil, fmt.Errorf("%s: type must be a string, got %s", fnName, args[1].Type())
		}
		typeName = string(s)
		hasType = true
	}

	var rest []starlark.Tuple
	for _, kv := range kwargs {
		k := string(kv[0].(starlark.String))
		switch k {
		case "name":
			if hasName {
				return "", "", nil, fmt.Errorf("%s: duplicate argument %q", fnName, "name")
			}
			s, ok := kv[1].(starlark.String)
			if !ok {
				return "", "", nil, fmt.Errorf("%s: name must be a string, got %s", fnName, kv[1].Type())
			}
			name = string(s)
			hasName = true
		case "type":
			if hasType {
				return "", "", nil, fmt.Errorf("%s: duplicate argument %q", fnName, "type")
			}
			s, ok := kv[1].(starlark.String)
			if !ok {
				return "", "", nil, fmt.Errorf("%s: type must be a string, got %s", fnName, kv[1].Type())
			}
			typeName = string(s)
			hasType = true
		default:
			rest = append(rest, kv)
		}
	}

	if !hasName {
		return "", "", nil, fmt.Errorf("%s: missing required argument %q", fnName, "name")
	}
	if !hasType {
		return "", "", nil, fmt.Errorf("%s: missing required argument %q", fnName, "type")
	}
	return name, typeName, rest, nil
}

func unpackEndpointList(v starlark.Value) ([]config.EndpointRef, error) {
	switch x := v.(type) {
	case *endpointHandle, starlark.String:
		ref, err := toEndpointRef(x)
		if err != nil {
			return nil, err
		}
		return []config.EndpointRef{ref}, nil
	case *starlark.List:
		out := make([]config.EndpointRef, x.Len())
		for i := range x.Len() {
			ref, err := toEndpointRef(x.Index(i))
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out[i] = ref
		}
		return out, nil
	case starlark.Tuple:
		out := make([]config.EndpointRef, len(x))
		for i, item := range x {
			ref, err := toEndpointRef(item)
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out[i] = ref
		}
		return out, nil
	default:
		return nil, fmt.Errorf("expected endpoint or list of endpoints, got %s", v.Type())
	}
}

func unpackTransformList(v starlark.Value) ([]config.TransformRef, error) {
	switch x := v.(type) {
	case *transformHandle, starlark.String, *starlark.Dict:
		ref, err := toTransformRef(x)
		if err != nil {
			return nil, err
		}
		return []config.TransformRef{ref}, nil
	case *starlark.List:
		out := make([]config.TransformRef, x.Len())
		for i := range x.Len() {
			ref, err := toTransformRef(x.Index(i))
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out[i] = ref
		}
		return out, nil
	case starlark.Tuple:
		out := make([]config.TransformRef, len(x))
		for i, item := range x {
			ref, err := toTransformRef(item)
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out[i] = ref
		}
		return out, nil
	default:
		return nil, fmt.Errorf("expected transform or list of transforms, got %s", v.Type())
	}
}

func unpackRouteList(v starlark.Value) ([]config.RouteSpec, error) {
	parseItem := func(item starlark.Value) (config.RouteSpec, error) {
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
			name, _ := m["name"].(string)
			var match map[string]any
			if nested, ok := m["match"].(map[string]any); ok {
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
	}

	switch x := v.(type) {
	case *starlark.List:
		out := make([]config.RouteSpec, x.Len())
		for i := range x.Len() {
			rt, err := parseItem(x.Index(i))
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out[i] = rt
		}
		return out, nil
	case starlark.Tuple:
		out := make([]config.RouteSpec, len(x))
		for i, item := range x {
			rt, err := parseItem(item)
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out[i] = rt
		}
		return out, nil
	default:
		return nil, fmt.Errorf("expected list of routes, got %s", v.Type())
	}
}
