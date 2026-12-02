package wasm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"

	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
)

const (
	defaultEntry      = "process"
	defaultBufferSize = 4096
)

// Option configures a Wasm Transformer.
type Option func(*options) error

type options struct {
	name         string
	wasmBytes    []byte
	file         string
	entry        string
	bufferSize   int
	bufferOffset uint32
	timeout      time.Duration
	logger       *slog.Logger
}

// WithName sets the transformer's module name.
func WithName(name string) Option {
	return func(o *options) error {
		if name == "" {
			return fmt.Errorf("wasm transformer name must not be empty")
		}
		o.name = name
		return nil
	}
}

// WithBytes supplies compiled WebAssembly binary bytes directly.
func WithBytes(wasmBytes []byte) Option {
	return func(o *options) error {
		if len(wasmBytes) == 0 {
			return fmt.Errorf("wasm bytes must not be empty")
		}
		o.wasmBytes = bytes.Clone(wasmBytes)
		return nil
	}
}

// WithFile loads a compiled .wasm module from path.
func WithFile(path string) Option {
	return func(o *options) error {
		if path == "" {
			return fmt.Errorf("wasm file path must not be empty")
		}
		o.file = path
		return nil
	}
}

// WithEntry sets the exported guest function name invoked for each packet.
// Defaults to "process".
func WithEntry(fnName string) Option {
	return func(o *options) error {
		if fnName == "" {
			return fmt.Errorf("wasm entry function name must not be empty")
		}
		o.entry = fnName
		return nil
	}
}

// WithBufferSize sets the initial scratch buffer capacity (in bytes) allocated
// per Wasm instance for packet payloads. Defaults to 4096.
func WithBufferSize(n int) Option {
	return func(o *options) error {
		if n <= 0 {
			return fmt.Errorf("wasm buffer size must be positive, got %d", n)
		}
		o.bufferSize = n
		return nil
	}
}

// WithBufferOffset sets the fixed linear memory offset used when the guest
// module does not export an "alloc" function. Defaults to 0.
func WithBufferOffset(offset uint32) Option {
	return func(o *options) error {
		o.bufferOffset = offset
		return nil
	}
}

// WithTimeout sets an optional per-packet execution timeout enforced via
// wazero's context cancellation. Zero disables the per-packet timeout.
func WithTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d < 0 {
			return fmt.Errorf("wasm timeout must be non-negative, got %v", d)
		}
		o.timeout = d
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
	mod       api.Module
	mem       api.Memory
	processFn api.Function
	allocFn   api.Function
	deallocFn api.Function

	bufPtr uint32
	bufCap uint32
	stack  [3]uint64
	state  callState
}

func (inst *wasmInstance) ensureBuffer(ctx context.Context, needed uint32, minCap, fixedOffset uint32) error {
	targetCap := max(needed, minCap)
	if inst.bufCap >= targetCap {
		return nil
	}

	if inst.allocFn != nil {
		if inst.bufCap > 0 && inst.deallocFn != nil {
			_, _ = inst.deallocFn.Call(ctx, uint64(inst.bufPtr), uint64(inst.bufCap))
		}
		res, err := inst.allocFn.Call(ctx, uint64(targetCap))
		if err != nil {
			return fmt.Errorf("alloc(%d): %w", targetCap, err)
		}
		ptr := uint32(res[0])
		if uint64(ptr)+uint64(targetCap) > uint64(inst.mem.Size()) {
			return fmt.Errorf("alloc(%d) returned out-of-bounds pointer %d (memory size %d)", targetCap, ptr, inst.mem.Size())
		}
		inst.bufPtr = ptr
		inst.bufCap = targetCap
		return nil
	}

	// No guest allocator: use the fixed offset inside exported linear memory.
	memSize := inst.mem.Size()
	if uint64(fixedOffset)+uint64(targetCap) > uint64(memSize) {
		if uint64(fixedOffset)+uint64(needed) > uint64(memSize) {
			return fmt.Errorf("packet payload (%d bytes) exceeds guest linear memory (%d bytes at offset %d); export alloc or increase memory", needed, memSize, fixedOffset)
		}
		targetCap = memSize - fixedOffset
	}
	inst.bufPtr = fixedOffset
	inst.bufCap = targetCap
	return nil
}

// Transformer executes a compiled WebAssembly module on every packet using a
// pool of reusable Wasm instances. It is safe for concurrent use by multiple
// goroutines and implements io.Closer.
type Transformer struct {
	name         string
	entry        string
	bufferSize   uint32
	bufferOffset uint32
	timeout      time.Duration
	logger       *slog.Logger

	rt       wazero.Runtime
	compiled wazero.CompiledModule

	mu        sync.Mutex
	idle      []*wasmInstance
	closed    bool
	closeOnce sync.Once
}

var (
	_ module.Transformer = (*Transformer)(nil)
	_ io.Closer          = (*Transformer)(nil)
)

// New compiles the WebAssembly binary, instantiates host & WASI modules, and
// pre-warms an initial instance to validate exports eagerly.
func New(opts ...Option) (*Transformer, error) {
	o := options{
		name:       "wasm",
		entry:      defaultEntry,
		bufferSize: defaultBufferSize,
		logger:     slog.Default(),
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("wasm transformer option must not be nil")
		}
		if err := opt(&o); err != nil {
			return nil, err
		}
	}

	if len(o.wasmBytes) > 0 && o.file != "" {
		return nil, fmt.Errorf("wasm %q: specify either bytes or file, not both", o.name)
	}
	if len(o.wasmBytes) == 0 && o.file == "" {
		return nil, fmt.Errorf("wasm %q: either bytes or file is required", o.name)
	}

	raw := o.wasmBytes
	if o.file != "" {
		var err error
		raw, err = os.ReadFile(o.file)
		if err != nil {
			return nil, fmt.Errorf("wasm %q: read file %q: %w", o.name, o.file, err)
		}
	}

	initCtx := context.Background()
	rtCfg := wazero.NewRuntimeConfig()
	if o.timeout > 0 {
		rtCfg = rtCfg.WithCloseOnContextDone(true)
	}
	rt := wazero.NewRuntimeWithConfig(initCtx, rtCfg)

	cleanup := func() {
		_ = rt.Close(initCtx)
	}

	if _, err := wasi_snapshot_preview1.Instantiate(initCtx, rt); err != nil {
		cleanup()
		return nil, fmt.Errorf("wasm %q: instantiate WASI: %w", o.name, err)
	}

	if err := instantiateHostModule(initCtx, rt); err != nil {
		cleanup()
		return nil, fmt.Errorf("wasm %q: instantiate host module: %w", o.name, err)
	}

	compiled, err := rt.CompileModule(initCtx, raw)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("wasm %q: compile module: %w", o.name, err)
	}

	t := &Transformer{
		name:         o.name,
		entry:        o.entry,
		bufferSize:   uint32(o.bufferSize),
		bufferOffset: o.bufferOffset,
		timeout:      o.timeout,
		logger:       o.logger,
		rt:           rt,
		compiled:     compiled,
	}

	// Pre-instantiate one instance eagerly so missing exports or bad signatures
	// fail fast during New instead of on the first packet.
	inst, err := t.newInstance(initCtx)
	if err != nil {
		cleanup()
		return nil, err
	}
	t.idle = append(t.idle, inst)

	return t, nil
}

// Name returns the transformer's module name.
func (t *Transformer) Name() string {
	return t.name
}

// Close releases all pooled Wasm instances and closes the wazero runtime.
// Safe to call multiple times.
func (t *Transformer) Close() error {
	var err error
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closed = true
		t.idle = nil
		t.mu.Unlock()
		err = t.rt.Close(context.Background())
	})
	return err
}

// Process acquires a pooled Wasm instance, copies pkt.Payload into its linear
// memory, invokes the exported entry function, and applies mutations/verdicts.
func (t *Transformer) Process(ctx context.Context, pkt *packet.Packet) (*packet.Packet, module.Action, error) {
	if pkt == nil {
		return nil, module.Drop, fmt.Errorf("wasm %q: nil packet", t.name)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, module.Drop, err
	}

	inst, err := t.acquire()
	if err != nil {
		return nil, module.Drop, err
	}
	defer t.release(inst)

	callCtx := ctx
	var cancel context.CancelFunc
	if t.timeout > 0 {
		callCtx, cancel = context.WithTimeout(ctx, t.timeout)
		defer cancel()
	}

	inst.state = callState{
		pkt:        pkt,
		logger:     t.logger,
		moduleName: t.name,
	}
	callCtx = withCallState(callCtx, &inst.state)

	payloadLen := uint32(len(pkt.Payload))
	if err := inst.ensureBuffer(callCtx, payloadLen, t.bufferSize, t.bufferOffset); err != nil {
		return nil, module.Drop, fmt.Errorf("wasm %q: %w", t.name, err)
	}

	if payloadLen > 0 {
		if !inst.mem.Write(inst.bufPtr, pkt.Payload) {
			return nil, module.Drop, fmt.Errorf("wasm %q: failed to write %d payload bytes to guest memory", t.name, payloadLen)
		}
	}

	inst.stack[0] = uint64(inst.bufPtr)
	inst.stack[1] = uint64(payloadLen)
	inst.stack[2] = uint64(inst.bufCap)
	if err := inst.processFn.CallWithStack(callCtx, inst.stack[:]); err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			return nil, module.Drop, fmt.Errorf("wasm %q: execution timed out after %v", t.name, t.timeout)
		}
		return nil, module.Drop, fmt.Errorf("wasm %q: call %s: %w", t.name, t.entry, err)
	}

	ret := int32(inst.stack[0])
	if ret < 0 {
		return nil, module.Drop, nil
	}

	if !inst.state.payloadOverride {
		newLen := uint32(ret)
		if newLen > inst.bufCap {
			return nil, module.Drop, fmt.Errorf("wasm %q: returned payload length %d exceeds buffer capacity %d", t.name, newLen, inst.bufCap)
		}
		if newLen == 0 {
			updatePayload(pkt, nil)
		} else {
			raw, ok := inst.mem.Read(inst.bufPtr, newLen)
			if !ok {
				return nil, module.Drop, fmt.Errorf("wasm %q: failed to read %d bytes from guest memory", t.name, newLen)
			}
			updatePayload(pkt, bytes.Clone(raw))
		}
	}

	return pkt, module.Continue, nil
}

func (t *Transformer) acquire() (*wasmInstance, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, fmt.Errorf("wasm %q: transformer is closed", t.name)
	}
	if n := len(t.idle); n > 0 {
		inst := t.idle[n-1]
		t.idle[n-1] = nil
		t.idle = t.idle[:n-1]
		t.mu.Unlock()
		return inst, nil
	}
	t.mu.Unlock()

	return t.newInstance(context.Background())
}

func (t *Transformer) release(inst *wasmInstance) {
	if inst == nil || inst.mod.IsClosed() {
		return
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		_ = inst.mod.Close(context.Background())
		return
	}
	t.idle = append(t.idle, inst)
	t.mu.Unlock()
}

func (t *Transformer) newInstance(ctx context.Context) (*wasmInstance, error) {
	// Use an anonymous module config without running _start automatically so
	// WASI modules stay alive across multiple packet calls.
	modCfg := wazero.NewModuleConfig().
		WithName("").
		WithStartFunctions()

	mod, err := t.rt.InstantiateModule(ctx, t.compiled, modCfg)
	if err != nil {
		return nil, fmt.Errorf("wasm %q: instantiate module: %w", t.name, err)
	}

	if initFn := mod.ExportedFunction("_initialize"); initFn != nil {
		if _, err := initFn.Call(ctx); err != nil {
			_ = mod.Close(ctx)
			return nil, fmt.Errorf("wasm %q: _initialize: %w", t.name, err)
		}
	}

	mem := mod.Memory()
	if mem == nil {
		_ = mod.Close(ctx)
		return nil, fmt.Errorf("wasm %q: module must export linear memory", t.name)
	}

	processFn := mod.ExportedFunction(t.entry)
	if processFn == nil {
		_ = mod.Close(ctx)
		return nil, fmt.Errorf("wasm %q: exported function %q not found", t.name, t.entry)
	}
	def := processFn.Definition()
	params := def.ParamTypes()
	results := def.ResultTypes()
	if len(params) != 3 || params[0] != api.ValueTypeI32 || params[1] != api.ValueTypeI32 || params[2] != api.ValueTypeI32 ||
		len(results) != 1 || results[0] != api.ValueTypeI32 {
		_ = mod.Close(ctx)
		return nil, fmt.Errorf("wasm %q: %s must have signature (i32, i32, i32) -> i32, got (%v) -> (%v)", t.name, t.entry, params, results)
	}

	allocFn := mod.ExportedFunction("alloc")
	if allocFn != nil {
		ad := allocFn.Definition()
		if len(ad.ParamTypes()) != 1 || ad.ParamTypes()[0] != api.ValueTypeI32 ||
			len(ad.ResultTypes()) != 1 || ad.ResultTypes()[0] != api.ValueTypeI32 {
			_ = mod.Close(ctx)
			return nil, fmt.Errorf("wasm %q: alloc must have signature (i32) -> i32", t.name)
		}
	}

	deallocFn := mod.ExportedFunction("dealloc")
	if deallocFn != nil {
		dd := deallocFn.Definition()
		if len(dd.ParamTypes()) != 2 || dd.ParamTypes()[0] != api.ValueTypeI32 || dd.ParamTypes()[1] != api.ValueTypeI32 ||
			len(dd.ResultTypes()) != 0 {
			_ = mod.Close(ctx)
			return nil, fmt.Errorf("wasm %q: dealloc must have signature (i32, i32) -> ()", t.name)
		}
	}

	inst := &wasmInstance{
		mod:       mod,
		mem:       mem,
		processFn: processFn,
		allocFn:   allocFn,
		deallocFn: deallocFn,
	}
	return inst, nil
}
