package starlark

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"sync"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/hook"
	"github.com/mazdakn/darkoob/internal/starutil"
)

const (
	defaultEntry           = "hook"
	defaultMaxSteps        = uint64(100_000)
	maxAllowedSteps        = uint64(10_000_000)
	defaultCompileMaxSteps = uint64(1_000_000)
	maxBuiltinBytes        = 256 * 1024
	maxHookScriptBytes     = 4 << 20
)

// Option configures a Starlark Hook.
type Option func(*options) error

type options struct {
	name     string
	code     string
	hasCode  bool
	file     string
	entry    string
	maxSteps uint64
	logger   *slog.Logger
}

// WithName sets the hook name.
func WithName(name string) Option {
	return func(o *options) error {
		if name == "" {
			return fmt.Errorf("starlark hook name must not be empty")
		}
		o.name = name
		return nil
	}
}

// WithCode supplies inline Starlark source code defining the entry function.
func WithCode(code string) Option {
	return func(o *options) error {
		o.code = code
		o.hasCode = true
		return nil
	}
}

// WithFile loads Starlark source code from path.
func WithFile(path string) Option {
	return func(o *options) error {
		if path == "" {
			return fmt.Errorf("starlark hook file path must not be empty")
		}
		o.file = path
		return nil
	}
}

// WithEntry sets the Starlark function name called for each hook invocation.
// Defaults to "hook".
func WithEntry(fnName string) Option {
	return func(o *options) error {
		if fnName == "" {
			return fmt.Errorf("starlark hook entry function name must not be empty")
		}
		o.entry = fnName
		return nil
	}
}

// WithMaxSteps sets the per-invocation Starlark execution step budget.
// Defaults to 100,000. Must be in [1, 10_000_000].
func WithMaxSteps(steps uint64) Option {
	return func(o *options) error {
		if steps == 0 || steps > maxAllowedSteps {
			return fmt.Errorf("starlark hook max_steps must be in [1, %d], got %d", maxAllowedSteps, steps)
		}
		o.maxSteps = steps
		return nil
	}
}

// WithLogger sets the structured logger used for Starlark print(...) calls.
func WithLogger(logger *slog.Logger) Option {
	return func(o *options) error {
		if logger != nil {
			o.logger = logger
		}
		return nil
	}
}

// actionValue is the predeclared ALLOW / DENY Starlark constant type.
type actionValue hook.Action

var _ starlark.Value = actionValue(0)

func (a actionValue) String() string        { return hook.Action(a).String() }
func (a actionValue) Type() string          { return "hook_action" }
func (a actionValue) Freeze()               {}
func (a actionValue) Truth() starlark.Bool  { return starlark.Bool(hook.Action(a) == hook.Allow) }
func (a actionValue) Hash() (uint32, error) { return uint32(a) + 1, nil }

type hookCallState struct {
	thread starlark.Thread
	sc     starlarkContext
	args   starlark.Tuple
}

// Hook runs a pre-compiled, frozen Starlark function against a *hook.Context.
// It is safe for concurrent use by multiple goroutines.
type Hook struct {
	name     string
	entryFn  starlark.Callable
	maxSteps uint64
	logger   *slog.Logger
	printFn  func(*starlark.Thread, string)
	pool     sync.Pool
}

var _ hook.Hook = (*Hook)(nil)

// New compiles the configured Starlark script, freezes its globals, and returns
// a ready-to-use Hook.
func New(opts ...Option) (*Hook, error) {
	o := options{
		name:     "starlark-hook",
		entry:    defaultEntry,
		maxSteps: defaultMaxSteps,
		logger:   slog.Default(),
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("starlark hook option must not be nil")
		}
		if err := opt(&o); err != nil {
			return nil, err
		}
	}

	if o.hasCode && o.file != "" {
		return nil, fmt.Errorf("starlark hook %q: specify either code or file, not both", o.name)
	}
	if !o.hasCode && o.file == "" {
		return nil, fmt.Errorf("starlark hook %q: either code or file is required", o.name)
	}

	filename := o.name + ".star"
	var src any = o.code
	if o.file != "" {
		f, err := os.Open(o.file)
		if err != nil {
			return nil, fmt.Errorf("starlark hook %q: read file %q: %w", o.name, o.file, err)
		}
		info, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("starlark hook %q: stat file %q: %w", o.name, o.file, statErr)
		}
		if !info.Mode().IsRegular() {
			_ = f.Close()
			return nil, fmt.Errorf("starlark hook %q: %q is not a regular file", o.name, o.file)
		}
		data, readErr := io.ReadAll(io.LimitReader(f, maxHookScriptBytes+1))
		_ = f.Close()
		if readErr != nil {
			return nil, fmt.Errorf("starlark hook %q: read file %q: %w", o.name, o.file, readErr)
		}
		if int64(len(data)) > maxHookScriptBytes {
			return nil, fmt.Errorf("starlark hook %q: file %q exceeds maximum size (%d bytes)", o.name, o.file, maxHookScriptBytes)
		}
		filename = o.file
		src = data
	}

	thread := &starlark.Thread{
		Name: "init:" + o.name,
		Print: func(_ *starlark.Thread, msg string) {
			o.logger.Debug("starlark hook print", "hook", o.name, "msg", msg)
		},
	}
	thread.SetMaxExecutionSteps(defaultCompileMaxSteps)

	globals, err := starlark.ExecFileOptions(starutil.FileOptions(), thread, filename, src, hookPredeclared())
	if err != nil {
		return nil, fmt.Errorf("starlark hook %q: compile %s: %w", o.name, filename, err)
	}

	entryVal, ok := globals[o.entry]
	if !ok {
		return nil, fmt.Errorf("starlark hook %q: entry function %q not defined in %s", o.name, o.entry, filename)
	}
	entryFn, ok := entryVal.(starlark.Callable)
	if !ok {
		return nil, fmt.Errorf("starlark hook %q: entry %q is %s, expected callable function", o.name, o.entry, entryVal.Type())
	}

	name := o.name
	logger := o.logger
	return &Hook{
		name:     name,
		entryFn:  entryFn,
		maxSteps: o.maxSteps,
		logger:   logger,
		printFn: func(_ *starlark.Thread, msg string) {
			logger.Debug("starlark hook print", "hook", name, "msg", msg)
		},
	}, nil
}

// Name returns the hook name.
func (h *Hook) Name() string {
	return h.name
}

// Run invokes the compiled Starlark entry function with a context proxy and
// translates its return value into a hook.Action.
func (h *Hook) Run(ctx context.Context, hctx *hook.Context) (hook.Action, error) {
	if hctx == nil {
		return hook.Deny, fmt.Errorf("starlark hook %q: nil context", h.name)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return hook.Deny, err
		}
	}

	var st *hookCallState
	if v := h.pool.Get(); v != nil {
		st = v.(*hookCallState)
	} else {
		st = &hookCallState{
			thread: starlark.Thread{
				Name:  h.name,
				Print: h.printFn,
			},
		}
		st.args = starlark.Tuple{&st.sc}
	}
	steps := st.thread.ExecutionSteps()
	if steps > math.MaxUint64-h.maxSteps {
		st.thread = starlark.Thread{
			Name:  h.name,
			Print: h.printFn,
		}
		steps = 0
	}
	st.thread.SetMaxExecutionSteps(steps + h.maxSteps)
	st.sc.hctx = hctx
	st.sc.frozen = false
	st.sc.capErr = nil

	var stopCancel func() bool
	if ctx != nil && ctx.Done() != nil {
		thread := &st.thread
		stopCancel = context.AfterFunc(ctx, func() {
			thread.Cancel("context canceled")
		})
	}

	ret, err := starlark.Call(&st.thread, h.entryFn, st.args, nil)
	canceled := false
	if stopCancel != nil {
		canceled = !stopCancel()
	}
	capErr := st.sc.capErr
	if !canceled && err == nil && capErr == nil {
		st.sc.hctx = nil
		st.sc.frozen = false
		st.sc.capErr = nil
		h.pool.Put(st)
	}

	if capErr != nil {
		return hook.Deny, fmt.Errorf("starlark hook %q: %w", h.name, capErr)
	}
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return hook.Deny, fmt.Errorf("starlark hook %q: %w", h.name, ctx.Err())
		}
		return hook.Deny, fmt.Errorf("starlark hook %q: %w", h.name, err)
	}

	var act hook.Action
	switch v := ret.(type) {
	case actionValue:
		act = hook.Action(v)
	case starlark.NoneType:
		act = hook.Allow
	case starlark.Bool:
		if !bool(v) {
			act = hook.Deny
		} else {
			act = hook.Allow
		}
	default:
		return hook.Deny, fmt.Errorf("starlark hook %q: invalid return type %s (expected ALLOW, DENY, bool, or None)", h.name, ret.Type())
	}

	if act == hook.Deny && !hctx.HasCapability(hook.CapVerdict) {
		return hook.Deny, fmt.Errorf("starlark hook %q: %w", h.name, hook.DeniedError(hook.CapVerdict, hctx.Event()))
	}
	return act, nil
}

func hookPredeclared() starlark.StringDict {
	return starlark.StringDict{
		"ALLOW":      actionValue(hook.Allow),
		"DENY":       actionValue(hook.Deny),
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
