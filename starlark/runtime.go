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
	"slices"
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

// ReadScriptFile opens path, verifies it is a regular file, and reads at most
// maxBytes bytes.
func ReadScriptFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ReadScript(f, path, maxBytes)
}

// ScriptConfig configures CompileScript.
type ScriptConfig struct {
	Name        string
	Code        string
	File        string
	Entry       string
	MaxSteps    uint64
	Logger      *slog.Logger
	Predeclared starlark.StringDict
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

	thread := &starlark.Thread{
		Name:  "init:" + name,
		Print: printFn,
	}
	thread.SetMaxExecutionSteps(defaultCompileMaxSteps)

	globals, err := starlark.ExecFileOptions(FileOptions(), thread, filename, src, predeclared)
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
			return nil, err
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
		thread := &st.thread
		stopCancel = context.AfterFunc(ctx, func() {
			thread.Cancel("context canceled")
		})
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
	return starlark.String(hex.EncodeToString([]byte(data))), nil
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
	if idx, ok := items.(starlark.Indexable); ok && idx.Len() > maxBuiltinBytes {
		return nil, fmt.Errorf("bytes: length %d exceeds maximum %d bytes", idx.Len(), maxBuiltinBytes)
	}
	iter := items.Iterate()
	defer iter.Done()

	var out []byte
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

// stringsToList converts a Go string slice into a Starlark list.
func stringsToList(items []string) *starlark.List {
	elems := make([]starlark.Value, len(items))
	for i, s := range items {
		elems[i] = starlark.String(s)
	}
	return starlark.NewList(elems)
}

// frozenDict converts a Go map into a frozen Starlark dict snapshot.
func frozenDict(m map[string]any) *starlark.Dict {
	d := goMapToDict(m)
	d.Freeze()
	return d
}

// goMapToDict converts a Go string-keyed map into a Starlark dict in sorted
// key order.
func goMapToDict(m map[string]any) *starlark.Dict {
	d := starlark.NewDict(len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		_ = d.SetKey(starlark.String(k), FromGo(m[k]))
	}
	return d
}

// FromGo converts a plain Go value into a Starlark value.
func FromGo(v any) starlark.Value {
	switch x := v.(type) {
	case nil:
		return starlark.None
	case bool:
		return starlark.Bool(x)
	case int:
		return starlark.MakeInt(x)
	case int8:
		return starlark.MakeInt(int(x))
	case int16:
		return starlark.MakeInt(int(x))
	case int32:
		return starlark.MakeInt(int(x))
	case int64:
		return starlark.MakeInt64(x)
	case uint:
		return starlark.MakeUint(x)
	case uint8:
		return starlark.MakeUint(uint(x))
	case uint16:
		return starlark.MakeUint(uint(x))
	case uint32:
		return starlark.MakeUint64(uint64(x))
	case uint64:
		return starlark.MakeUint64(x)
	case float32:
		return starlark.Float(x)
	case float64:
		return starlark.Float(x)
	case string:
		return starlark.String(x)
	case []byte:
		return starlark.String(x)
	case []any:
		elems := make([]starlark.Value, len(x))
		for i, item := range x {
			elems[i] = FromGo(item)
		}
		return starlark.NewList(elems)
	case []string:
		return stringsToList(x)
	case map[string]any:
		return goMapToDict(x)
	default:
		return starlark.String(fmt.Sprint(x))
	}
}

// metaGetBuiltin constructs a Starlark get_meta(key, default=None) method
// backed by get.
func metaGetBuiltin(name string, get func(string) (any, bool)) *starlark.Builtin {
	return starlark.NewBuiltin(name, func(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var key string
		var defVal starlark.Value = starlark.None
		if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "default?", &defVal); err != nil {
			return nil, err
		}
		v, ok := get(key)
		if !ok {
			return defVal, nil
		}
		return FromGo(v), nil
	})
}

// metaSetBuiltin constructs a Starlark set_meta(key, value) method backed by
// set, rejecting writes when isFrozen reports true or key is empty.
func metaSetBuiltin(name, kind string, isFrozen func() bool, set func(string, any)) *starlark.Builtin {
	return starlark.NewBuiltin(name, func(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if isFrozen != nil && isFrozen() {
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
			return nil, fmt.Errorf("%s(%q): %w", name, key, err)
		}
		set(key, goVal)
		return starlark.None, nil
	})
}

// metaDelBuiltin constructs a Starlark del_meta(key) method backed by del,
// rejecting writes when isFrozen reports true.
func metaDelBuiltin(name, kind string, isFrozen func() bool, del func(string)) *starlark.Builtin {
	return starlark.NewBuiltin(name, func(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if isFrozen != nil && isFrozen() {
			return nil, fmt.Errorf("cannot modify frozen %s", kind)
		}
		var key string
		if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key); err != nil {
			return nil, err
		}
		del(key)
		return starlark.None, nil
	})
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
