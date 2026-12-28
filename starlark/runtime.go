package starlark

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/netip"
	"os"
	"sync"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/net/proto"
)

const (
	// DefaultMaxSteps is the default per-invocation execution step budget for
	// runtime Starlark scripts.
	DefaultMaxSteps uint64 = 100_000
	// MaxAllowedSteps is the hard upper bound on per-invocation step budgets.
	MaxAllowedSteps uint64 = 10_000_000
	// MaxScriptBytes is the maximum script file size loaded from disk (4 MiB).
	MaxScriptBytes int64 = 4 << 20

	defaultCompileMaxSteps uint64 = 1_000_000
	maxBuiltinBytes               = 256 * 1024
)

// ReadScript verifies f is a regular file and reads at most maxBytes bytes.
func ReadScript(f *os.File, path string, maxBytes int64) ([]byte, error) {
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

// ReadScriptFile opens path without blocking on FIFOs, verifies it is a
// regular file, and reads at most maxBytes bytes.
func ReadScriptFile(path string, maxBytes int64) ([]byte, error) {
	f, err := openScriptFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ReadScript(f, path, maxBytes)
}

// ReadScriptFromRoot opens relPath inside root without blocking on FIFOs,
// verifies it is a regular file, and reads at most maxBytes bytes.
func ReadScriptFromRoot(root *os.Root, relPath, displayPath string, maxBytes int64) ([]byte, error) {
	f, err := openRootScriptFile(root, relPath)
	if err != nil {
		return nil, fmt.Errorf("path %q: %w", displayPath, err)
	}
	defer func() { _ = f.Close() }()
	return ReadScript(f, displayPath, maxBytes)
}

// ScriptConfig configures CompileScript.
type ScriptConfig struct {
	Name          string
	Code          string
	File          string
	Entry         string
	MaxSteps      uint64
	CompileBudget *uint64
	Logger        *slog.Logger
	Predeclared   starlark.StringDict
}

func compileOptions(opts Options, defaultName, defaultEntry string, predeclared starlark.StringDict) (*Script, error) {
	if opts.Name == "" {
		opts.Name = defaultName
	}
	if opts.Entry == "" {
		opts.Entry = defaultEntry
	}
	return CompileScript(ScriptConfig{
		Name:          opts.Name,
		Code:          opts.Code,
		File:          opts.File,
		Entry:         opts.Entry,
		MaxSteps:      opts.MaxSteps,
		CompileBudget: opts.CompileBudget,
		Logger:        opts.Logger,
		Predeclared:   predeclared,
	})
}

type callState struct {
	thread starlark.Thread
	args   starlark.Tuple
}

// Script is a pre-compiled, frozen Starlark callable invoked concurrently
// across packets or flow lifecycle events with per-call step budgeting and
// context cancellation.
type Script struct {
	name     string
	entryFn  starlark.Callable
	maxSteps uint64
	printFn  func(*starlark.Thread, string)
	pool     sync.Pool
}

// CompileScript compiles a Starlark script from inline code or a file, freezes
// its globals, and locates the entry callable.
func CompileScript(cfg ScriptConfig) (*Script, error) {
	if cfg.Name == "" {
		cfg.Name = "starlark"
	}
	if cfg.Entry == "" {
		return nil, fmt.Errorf("starlark %q: entry function name must not be empty", cfg.Name)
	}
	if cfg.MaxSteps == 0 {
		cfg.MaxSteps = DefaultMaxSteps
	}
	if cfg.MaxSteps > MaxAllowedSteps {
		return nil, fmt.Errorf("starlark %q: max_steps must be in [1, %d], got %d", cfg.Name, MaxAllowedSteps, cfg.MaxSteps)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Code != "" && cfg.File != "" {
		return nil, fmt.Errorf("starlark %q: specify either code or file, not both", cfg.Name)
	}
	if cfg.Code == "" && cfg.File == "" {
		return nil, fmt.Errorf("starlark %q: either code or file is required", cfg.Name)
	}

	filename := cfg.Name + ".star"
	var src any = cfg.Code
	if cfg.File != "" {
		data, err := ReadScriptFile(cfg.File, MaxScriptBytes)
		if err != nil {
			return nil, fmt.Errorf("starlark %q: read file %q: %w", cfg.Name, cfg.File, err)
		}
		filename = cfg.File
		src = data
	}

	predeclared := ByteBuiltins()
	maps.Copy(predeclared, cfg.Predeclared)

	name := cfg.Name
	logger := cfg.Logger
	printFn := func(_ *starlark.Thread, msg string) {
		logger.Debug("starlark print", "script", name, "msg", msg)
	}

	compileSteps := defaultCompileMaxSteps
	if cfg.CompileBudget != nil {
		if *cfg.CompileBudget == 0 {
			return nil, fmt.Errorf("starlark %q: compile step budget exhausted", name)
		}
		compileSteps = *cfg.CompileBudget
	}

	thread := &starlark.Thread{
		Name:  "init:" + name,
		Print: printFn,
	}
	thread.SetMaxExecutionSteps(compileSteps)

	globals, err := starlark.ExecFileOptions(FileOptions(), thread, filename, src, predeclared)
	if cfg.CompileBudget != nil {
		spent := thread.ExecutionSteps()
		if spent >= *cfg.CompileBudget {
			*cfg.CompileBudget = 0
		} else {
			*cfg.CompileBudget -= spent
		}
	}
	if err != nil {
		return nil, fmt.Errorf("starlark %q: compile %s: %w", name, filename, err)
	}

	entryVal, ok := globals[cfg.Entry]
	if !ok {
		return nil, fmt.Errorf("starlark %q: entry function %q not defined in %s", name, cfg.Entry, filename)
	}
	entryFn, ok := entryVal.(starlark.Callable)
	if !ok {
		return nil, fmt.Errorf("starlark %q: entry %q is %s, expected callable function", name, cfg.Entry, entryVal.Type())
	}

	return &Script{
		name:     name,
		entryFn:  entryFn,
		maxSteps: cfg.MaxSteps,
		printFn:  printFn,
	}, nil
}

// Name returns the compiled script's name.
func (s *Script) Name() string {
	return s.name
}

// Call invokes the compiled entry function with a single argument under the
// script's step budget and ctx cancellation.
func (s *Script) Call(ctx context.Context, arg starlark.Value) (starlark.Value, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("starlark %q: %w", s.name, err)
		}
	}

	var st *callState
	if v := s.pool.Get(); v != nil {
		st = v.(*callState)
	} else {
		st = &callState{
			thread: starlark.Thread{
				Name:  s.name,
				Print: s.printFn,
			},
			args: make(starlark.Tuple, 1),
		}
	}
	steps := st.thread.ExecutionSteps()
	if steps > math.MaxUint64-s.maxSteps {
		st.thread = starlark.Thread{
			Name:  s.name,
			Print: s.printFn,
		}
		steps = 0
	}
	st.thread.SetMaxExecutionSteps(steps + s.maxSteps)
	st.args[0] = arg

	var stopCancel func() bool
	if ctx != nil && ctx.Done() != nil {
		// Short step-budget calls complete in microseconds; avoid registering
		// context.AfterFunc on every packet (which allocates and contends on
		// the shared parent cancelCtx mutex across worker goroutines) unless
		// the script has an elevated step budget or ctx carries a deadline.
		_, hasDeadline := ctx.Deadline()
		if s.maxSteps > DefaultMaxSteps || hasDeadline {
			thread := &st.thread
			stopCancel = context.AfterFunc(ctx, func() {
				thread.Cancel("context canceled")
			})
		}
	}

	ret, err := starlark.Call(&st.thread, s.entryFn, st.args, nil)
	canceled := false
	if stopCancel != nil {
		canceled = !stopCancel()
	}
	st.args[0] = nil
	if !canceled && err == nil {
		s.pool.Put(st)
	}

	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return nil, fmt.Errorf("starlark %q: %w", s.name, ctx.Err())
		}
		return nil, fmt.Errorf("starlark %q: %w", s.name, err)
	}
	return ret, nil
}

// ByteBuiltins returns the standard byte-manipulation builtins available to
// runtime Starlark scripts (hex_encode, hex_decode, byte_at, bytes).
func ByteBuiltins() starlark.StringDict {
	return starlark.StringDict{
		"hex_encode": starlark.NewBuiltin("hex_encode", builtinHexEncode),
		"hex_decode": starlark.NewBuiltin("hex_decode", builtinHexDecode),
		"byte_at":    starlark.NewBuiltin("byte_at", builtinByteAt),
		"bytes":      starlark.NewBuiltin("bytes", builtinBytes),
	}
}

func builtinHexEncode(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var data string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "data", &data); err != nil {
		return nil, err
	}
	if len(data) > maxBuiltinBytes {
		return nil, fmt.Errorf("hex_encode: input length %d exceeds maximum %d bytes", len(data), maxBuiltinBytes)
	}
	const hexDigits = "0123456789abcdef"
	dst := make([]byte, len(data)*2)
	for i := range len(data) {
		b := data[i]
		dst[i*2] = hexDigits[b>>4]
		dst[i*2+1] = hexDigits[b&0x0f]
	}
	return starlark.String(dst), nil
}

func builtinHexDecode(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var encoded string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "data", &encoded); err != nil {
		return nil, err
	}
	if len(encoded) > 2*maxBuiltinBytes {
		return nil, fmt.Errorf("hex_decode: input length %d exceeds maximum %d hex characters", len(encoded), 2*maxBuiltinBytes)
	}
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("hex_decode: %w", err)
	}
	return starlark.String(raw), nil
}

func builtinByteAt(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var data string
	var idx int
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "data", &data, "index", &idx); err != nil {
		return nil, err
	}
	origIdx := idx
	if idx < 0 {
		idx += len(data)
	}
	if idx < 0 || idx >= len(data) {
		return nil, fmt.Errorf("byte_at: index %d out of range for length %d", origIdx, len(data))
	}
	return starlark.MakeInt(int(data[idx])), nil
}

func builtinBytes(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var items starlark.Iterable
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "values", &items); err != nil {
		return nil, err
	}
	var out []byte
	if idx, ok := items.(starlark.Indexable); ok {
		if idx.Len() > maxBuiltinBytes {
			return nil, fmt.Errorf("bytes: length %d exceeds maximum %d bytes", idx.Len(), maxBuiltinBytes)
		}
		out = make([]byte, 0, idx.Len())
	}
	iter := items.Iterate()
	defer iter.Done()

	var v starlark.Value
	for i := 0; iter.Next(&v); i++ {
		if i >= maxBuiltinBytes {
			return nil, fmt.Errorf("bytes: length exceeds maximum %d bytes", maxBuiltinBytes)
		}
		iv, ok := v.(starlark.Int)
		if !ok {
			return nil, fmt.Errorf("bytes[%d]: expected int, got %s", i, v.Type())
		}
		n, ok := iv.Int64()
		if !ok || n < 0 || n > 255 {
			return nil, fmt.Errorf("bytes[%d]: byte value %s out of range [0, 255]", i, iv.String())
		}
		out = append(out, byte(n))
	}
	return starlark.String(out), nil
}

type metaStore interface {
	GetMeta(key string) (any, bool)
	SetMeta(key string, val any)
	DelMeta(key string)
}

func isMetaFrozen(frozen, parentFrozen *bool) bool {
	return (frozen != nil && *frozen) || (parentFrozen != nil && *parentFrozen)
}

type metaBuiltins struct {
	getFn *starlark.Builtin
	setFn *starlark.Builtin
	delFn *starlark.Builtin
}

// attr returns a cached get_meta, set_meta, or del_meta Starlark builtin for
// a packet or flow proxy so repeated attribute lookups do not allocate.
func (m *metaBuiltins) attr(name, kind string, writable bool, frozen, parentFrozen *bool, store metaStore) (starlark.Value, error) {
	switch name {
	case "get_meta":
		if m.getFn == nil {
			m.getFn = starlark.NewBuiltin(kind+".get_meta", func(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
				var key string
				var defVal starlark.Value = starlark.None
				if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "default?", &defVal); err != nil {
					return nil, err
				}
				v, ok := store.GetMeta(key)
				if !ok {
					return defVal, nil
				}
				return FromGo(v), nil
			})
		}
		return m.getFn, nil
	case "set_meta":
		if !writable {
			return nil, starlark.NoSuchAttrError(fmt.Sprintf("%s has no attribute %q", kind, name))
		}
		if m.setFn == nil {
			m.setFn = starlark.NewBuiltin(kind+".set_meta", func(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
				if isMetaFrozen(frozen, parentFrozen) {
					return nil, fmt.Errorf("cannot modify frozen %s", kind)
				}
				var key string
				var val starlark.Value
				if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "value", &val); err != nil {
					return nil, err
				}
				if key == "" {
					return nil, fmt.Errorf("meta key must not be empty")
				}
				goVal, err := ToGo(val)
				if err != nil {
					return nil, fmt.Errorf("%s.set_meta(%q): %w", kind, key, err)
				}
				store.SetMeta(key, goVal)
				return starlark.None, nil
			})
		}
		return m.setFn, nil
	case "del_meta":
		if !writable {
			return nil, starlark.NoSuchAttrError(fmt.Sprintf("%s has no attribute %q", kind, name))
		}
		if m.delFn == nil {
			m.delFn = starlark.NewBuiltin(kind+".del_meta", func(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
				if isMetaFrozen(frozen, parentFrozen) {
					return nil, fmt.Errorf("cannot modify frozen %s", kind)
				}
				var key string
				if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key); err != nil {
					return nil, err
				}
				store.DelMeta(key)
				return starlark.None, nil
			})
		}
		return m.delFn, nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("%s has no attribute %q", kind, name))
	}
}

// decision is a named Starlark boolean verdict constant (e.g., ALLOW/DENY or
// CONTINUE/DROP).
type decision struct {
	label string
	allow bool
}

var _ starlark.Value = decision{}

func (d decision) String() string       { return d.label }
func (d decision) Type() string         { return "decision" }
func (d decision) Freeze()              {}
func (d decision) Truth() starlark.Bool { return starlark.Bool(d.allow) }
func (d decision) Hash() (uint32, error) {
	if d.allow {
		return 1, nil
	}
	return 2, nil
}

// evalDecision translates a Starlark script return value (decision, bool, or
// None) into an allow/continue boolean.
func evalDecision(scriptName string, ret starlark.Value, expected string) (bool, error) {
	switch v := ret.(type) {
	case decision:
		return v.allow, nil
	case starlark.NoneType:
		return true, nil
	case starlark.Bool:
		return bool(v), nil
	default:
		return false, fmt.Errorf("starlark %q: invalid return type %s (expected %s)", scriptName, ret.Type(), expected)
	}
}

// tupleAttr resolves standard 5-tuple attributes (proto, src, src_ip,
// src_port, dst, dst_ip, dst_port) shared by packet and flow Starlark proxies.
func tupleAttr(name string, p proto.Proto, src, dst netip.AddrPort) (starlark.Value, bool) {
	switch name {
	case "proto":
		return starlark.String(p.String()), true
	case "src":
		return starlark.String(addrPortString(src)), true
	case "src_ip":
		return starlark.String(addrString(src.Addr())), true
	case "src_port":
		return starlark.MakeInt(int(src.Port())), true
	case "dst":
		return starlark.String(addrPortString(dst)), true
	case "dst_ip":
		return starlark.String(addrString(dst.Addr())), true
	case "dst_port":
		return starlark.MakeInt(int(dst.Port())), true
	default:
		return nil, false
	}
}

func addrPortString(ap netip.AddrPort) string {
	if !ap.IsValid() {
		return ""
	}
	return ap.String()
}

func addrString(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	return addr.String()
}
