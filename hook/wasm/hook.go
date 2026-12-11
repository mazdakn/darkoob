package wasm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"

	"github.com/mazdakn/darkoob/hook"
)

const (
	defaultEntry            = "hook"
	defaultMemoryLimitPages = uint32(256) // 16 MiB (256 * 64 KiB Wasm pages)
)

// Option configures a Wasm Hook.
type Option func(*options) error

type options struct {
	name             string
	wasmBytes        []byte
	file             string
	entry            string
	timeout          time.Duration
	memoryLimitPages uint32
	maxPoolSize      int
	logger           *slog.Logger
}

// WithName sets the hook name.
func WithName(name string) Option {
	return func(o *options) error {
		if name == "" {
			return fmt.Errorf("wasm hook name must not be empty")
		}
		o.name = name
		return nil
	}
}

// WithBytes supplies compiled WebAssembly binary bytes directly.
func WithBytes(wasmBytes []byte) Option {
	return func(o *options) error {
		if len(wasmBytes) == 0 {
			return fmt.Errorf("wasm hook bytes must not be empty")
		}
		o.wasmBytes = bytes.Clone(wasmBytes)
		return nil
	}
}

// WithFile loads a compiled .wasm module from path.
func WithFile(path string) Option {
	return func(o *options) error {
		if path == "" {
			return fmt.Errorf("wasm hook file path must not be empty")
		}
		o.file = path
		return nil
	}
}

// WithEntry sets the exported guest function name invoked for each hook call.
// Defaults to "hook".
func WithEntry(fnName string) Option {
	return func(o *options) error {
		if fnName == "" {
			return fmt.Errorf("wasm hook entry function name must not be empty")
		}
		o.entry = fnName
		return nil
	}
}

// WithTimeout sets an optional per-invocation execution timeout enforced via
// wazero's context cancellation. Zero disables the timeout.
func WithTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d < 0 {
			return fmt.Errorf("wasm hook timeout must be non-negative, got %v", d)
		}
		o.timeout = d
		return nil
	}
}

// WithMemoryLimitPages sets the maximum number of 64 KiB WebAssembly linear
// memory pages a single guest instance may allocate or grow to. Defaults to
// 256 pages (16 MiB). Pass 0 to disable the limit.
func WithMemoryLimitPages(pages uint32) Option {
	return func(o *options) error {
		o.memoryLimitPages = pages
		return nil
	}
}

// WithMaxPoolSize sets the maximum number of idle Wasm instances retained in
// the instance pool. Defaults to max(runtime.GOMAXPROCS(0)*2, 4).
func WithMaxPoolSize(n int) Option {
	return func(o *options) error {
		if n <= 0 {
			return fmt.Errorf("wasm hook max_pool_size must be positive, got %d", n)
		}
		o.maxPoolSize = n
		return nil
	}
}

// WithLogger sets the structured logger used by the darkoob.log host function.
func WithLogger(logger *slog.Logger) Option {
	return func(o *options) error {
		if logger != nil {
			o.logger = logger
		}
		return nil
	}
}

type wasmInstance struct {
	mod    api.Module
	hookFn api.Function
	stack  [1]uint64
	state  callState
}

// Hook executes a compiled WebAssembly module on module events using a pool of
// reusable Wasm instances. It is safe for concurrent use by multiple goroutines
// and implements io.Closer.
type Hook struct {
	name        string
	entry       string
	timeout     time.Duration
	maxPoolSize int
	logger      *slog.Logger

	rt       wazero.Runtime
	compiled wazero.CompiledModule

	mu        sync.Mutex
	idle      []*wasmInstance
	closed    bool
	closeOnce sync.Once
}

var (
	_ hook.Hook = (*Hook)(nil)
	_ io.Closer = (*Hook)(nil)
)

// New compiles the WebAssembly binary, instantiates WASI and darkoob host
// modules, and pre-warms an initial instance to validate exports eagerly.
func New(opts ...Option) (*Hook, error) {
	o := options{
		name:             "wasm-hook",
		entry:            defaultEntry,
		memoryLimitPages: defaultMemoryLimitPages,
		maxPoolSize:      max(runtime.GOMAXPROCS(0)*2, 4),
		logger:           slog.Default(),
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("wasm hook option must not be nil")
		}
		if err := opt(&o); err != nil {
			return nil, err
		}
	}

	if len(o.wasmBytes) > 0 && o.file != "" {
		return nil, fmt.Errorf("wasm hook %q: specify either bytes or file, not both", o.name)
	}
	if len(o.wasmBytes) == 0 && o.file == "" {
		return nil, fmt.Errorf("wasm hook %q: either bytes or file is required", o.name)
	}

	raw := o.wasmBytes
	if o.file != "" {
		var err error
		raw, err = os.ReadFile(o.file)
		if err != nil {
			return nil, fmt.Errorf("wasm hook %q: read file %q: %w", o.name, o.file, err)
		}
	}

	initCtx := context.Background()
	rtCfg := wazero.NewRuntimeConfig().WithCloseOnContextDone(true)
	if o.memoryLimitPages > 0 {
		rtCfg = rtCfg.WithMemoryLimitPages(o.memoryLimitPages)
	}
	rt := wazero.NewRuntimeWithConfig(initCtx, rtCfg)

	cleanup := func() {
		_ = rt.Close(initCtx)
	}

	if _, err := wasi_snapshot_preview1.Instantiate(initCtx, rt); err != nil {
		cleanup()
		return nil, fmt.Errorf("wasm hook %q: instantiate WASI: %w", o.name, err)
	}

	if err := instantiateHostModule(initCtx, rt); err != nil {
		cleanup()
		return nil, fmt.Errorf("wasm hook %q: instantiate host module: %w", o.name, err)
	}

	compiled, err := rt.CompileModule(initCtx, raw)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("wasm hook %q: compile module: %w", o.name, err)
	}

	h := &Hook{
		name:        o.name,
		entry:       o.entry,
		timeout:     o.timeout,
		maxPoolSize: o.maxPoolSize,
		logger:      o.logger,
		rt:          rt,
		compiled:    compiled,
	}

	inst, err := h.newInstance(initCtx)
	if err != nil {
		cleanup()
		return nil, err
	}
	h.idle = append(h.idle, inst)

	return h, nil
}

// Name returns the hook name.
func (h *Hook) Name() string {
	return h.name
}

// Close releases all pooled Wasm instances and closes the wazero runtime.
// Safe to call multiple times.
func (h *Hook) Close() error {
	var err error
	h.closeOnce.Do(func() {
		h.mu.Lock()
		h.closed = true
		h.idle = nil
		h.mu.Unlock()
		err = h.rt.Close(context.Background())
	})
	return err
}

// Run acquires a pooled Wasm instance, binds hctx to the darkoob host module,
// invokes the exported entry function, and returns hook.Allow (>= 0) or
// hook.Deny (< 0).
func (h *Hook) Run(ctx context.Context, hctx *hook.Context) (hook.Action, error) {
	if hctx == nil {
		return hook.Deny, fmt.Errorf("wasm hook %q: nil context", h.name)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return hook.Deny, err
	}

	inst, err := h.acquire(ctx)
	if err != nil {
		return hook.Deny, err
	}
	reusable := false
	defer func() {
		inst.state = callState{}
		if reusable {
			h.release(inst)
		} else {
			_ = inst.mod.Close(context.Background())
		}
	}()

	callCtx := ctx
	var cancel context.CancelFunc
	if h.timeout > 0 {
		callCtx, cancel = context.WithTimeout(ctx, h.timeout)
		defer cancel()
	}

	inst.state = callState{
		hctx:     hctx,
		logger:   h.logger,
		hookName: h.name,
	}
	callCtx = withCallState(callCtx, &inst.state)

	inst.stack[0] = 0
	if err := inst.hookFn.CallWithStack(callCtx, inst.stack[:]); err != nil {
		if h.timeout > 0 && (errors.Is(err, context.DeadlineExceeded) || errors.Is(callCtx.Err(), context.DeadlineExceeded)) {
			return hook.Deny, fmt.Errorf("wasm hook %q: execution timed out after %v", h.name, h.timeout)
		}
		if ctx.Err() != nil {
			return hook.Deny, ctx.Err()
		}
		return hook.Deny, fmt.Errorf("wasm hook %q: call %s: %w", h.name, h.entry, err)
	}
	reusable = true
	if inst.state.capErr != nil {
		return hook.Deny, fmt.Errorf("wasm hook %q: %w", h.name, inst.state.capErr)
	}

	if int32(inst.stack[0]) < 0 {
		if !hctx.HasCapability(hook.CapVerdict) {
			return hook.Deny, fmt.Errorf("wasm hook %q: %w", h.name, hook.DeniedError(hook.CapVerdict, hctx.Event()))
		}
		return hook.Deny, nil
	}
	return hook.Allow, nil
}

func (h *Hook) acquire(ctx context.Context) (*wasmInstance, error) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, fmt.Errorf("wasm hook %q: hook is closed", h.name)
	}
	if n := len(h.idle); n > 0 {
		inst := h.idle[n-1]
		h.idle[n-1] = nil
		h.idle = h.idle[:n-1]
		h.mu.Unlock()
		return inst, nil
	}
	h.mu.Unlock()

	return h.newInstance(ctx)
}

func (h *Hook) release(inst *wasmInstance) {
	if inst == nil || inst.mod.IsClosed() {
		return
	}
	h.mu.Lock()
	if h.closed || len(h.idle) >= h.maxPoolSize {
		h.mu.Unlock()
		_ = inst.mod.Close(context.Background())
		return
	}
	h.idle = append(h.idle, inst)
	h.mu.Unlock()
}

func (h *Hook) newInstance(ctx context.Context) (*wasmInstance, error) {
	modCfg := wazero.NewModuleConfig().
		WithName("").
		WithStartFunctions()

	mod, err := h.rt.InstantiateModule(ctx, h.compiled, modCfg)
	if err != nil {
		return nil, fmt.Errorf("wasm hook %q: instantiate module: %w", h.name, err)
	}

	if initFn := mod.ExportedFunction("_initialize"); initFn != nil {
		if _, err := initFn.Call(ctx); err != nil {
			_ = mod.Close(ctx)
			return nil, fmt.Errorf("wasm hook %q: _initialize: %w", h.name, err)
		}
	}

	hookFn := mod.ExportedFunction(h.entry)
	if hookFn == nil {
		_ = mod.Close(ctx)
		return nil, fmt.Errorf("wasm hook %q: exported function %q not found", h.name, h.entry)
	}
	def := hookFn.Definition()
	params := def.ParamTypes()
	results := def.ResultTypes()
	if len(params) != 0 || len(results) != 1 || results[0] != api.ValueTypeI32 {
		_ = mod.Close(ctx)
		return nil, fmt.Errorf("wasm hook %q: %s must have signature () -> i32, got (%v) -> (%v)", h.name, h.entry, params, results)
	}

	return &wasmInstance{
		mod:    mod,
		hookFn: hookFn,
	}, nil
}
