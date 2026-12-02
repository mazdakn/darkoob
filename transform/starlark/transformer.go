package starlark

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"

	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
)

const (
	defaultEntry           = "process"
	defaultPacketMaxSteps  = uint64(100_000)
	defaultCompileMaxSteps = uint64(1_000_000)
)

// Option configures a Starlark Transformer.
type Option func(*options) error

type options struct {
	name            string
	code            string
	hasCode         bool
	file            string
	entry           string
	maxSteps        uint64
	compileMaxSteps uint64
	logger          *slog.Logger
}

// WithName sets the transformer's module name.
func WithName(name string) Option {
	return func(o *options) error {
		if name == "" {
			return fmt.Errorf("starlark transformer name must not be empty")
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
			return fmt.Errorf("starlark script file path must not be empty")
		}
		o.file = path
		return nil
	}
}

// WithEntry sets the Starlark function name called for each packet.
// Defaults to "process".
func WithEntry(fnName string) Option {
	return func(o *options) error {
		if fnName == "" {
			return fmt.Errorf("starlark entry function name must not be empty")
		}
		o.entry = fnName
		return nil
	}
}

// WithMaxSteps sets the per-packet Starlark execution step budget.
// Defaults to 100,000. Pass 0 to disable the limit.
func WithMaxSteps(steps uint64) Option {
	return func(o *options) error {
		o.maxSteps = steps
		return nil
	}
}

// WithCompileMaxSteps sets the step budget while evaluating top-level script
// initialization during New. Defaults to 1,000,000.
func WithCompileMaxSteps(steps uint64) Option {
	return func(o *options) error {
		o.compileMaxSteps = steps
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

// actionValue is the predeclared CONTINUE / DROP Starlark constant type.
type actionValue module.Action

var _ starlark.Value = actionValue(0)

func (a actionValue) String() string        { return module.Action(a).String() }
func (a actionValue) Type() string          { return "action" }
func (a actionValue) Freeze()               {}
func (a actionValue) Truth() starlark.Bool  { return starlark.Bool(module.Action(a) == module.Continue) }
func (a actionValue) Hash() (uint32, error) { return uint32(a) + 1, nil }

// Transformer runs a pre-compiled, frozen Starlark function on every packet.
// It is safe for concurrent use by multiple goroutines.
type Transformer struct {
	name     string
	entryFn  starlark.Callable
	maxSteps uint64
	logger   *slog.Logger
}

var _ module.Transformer = (*Transformer)(nil)

// New compiles the configured Starlark script, freezes its globals, and returns
// a ready-to-use Transformer.
func New(opts ...Option) (*Transformer, error) {
	o := options{
		name:            "starlark",
		entry:           defaultEntry,
		maxSteps:        defaultPacketMaxSteps,
		compileMaxSteps: defaultCompileMaxSteps,
		logger:          slog.Default(),
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, fmt.Errorf("starlark transformer option must not be nil")
		}
		if err := opt(&o); err != nil {
			return nil, err
		}
	}

	if o.hasCode && o.file != "" {
		return nil, fmt.Errorf("starlark %q: specify either code or file, not both", o.name)
	}
	if !o.hasCode && o.file == "" {
		return nil, fmt.Errorf("starlark %q: either code or file is required", o.name)
	}

	filename := o.name + ".star"
	var src any = o.code
	if o.file != "" {
		data, err := os.ReadFile(o.file)
		if err != nil {
			return nil, fmt.Errorf("starlark %q: read file %q: %w", o.name, o.file, err)
		}
		filename = o.file
		src = data
	}

	thread := &starlark.Thread{
		Name: "init:" + o.name,
		Print: func(_ *starlark.Thread, msg string) {
			o.logger.Debug("starlark transform print", "module", o.name, "msg", msg)
		},
	}
	if o.compileMaxSteps > 0 {
		thread.SetMaxExecutionSteps(o.compileMaxSteps)
	}

	fileOpts := &syntax.FileOptions{
		Set:             true,
		TopLevelControl: true,
		GlobalReassign:  true,
		While:           false,
		Recursion:       false,
	}

	globals, err := starlark.ExecFileOptions(fileOpts, thread, filename, src, transformPredeclared())
	if err != nil {
		return nil, fmt.Errorf("starlark %q: compile %s: %w", o.name, filename, err)
	}

	entryVal, ok := globals[o.entry]
	if !ok {
		return nil, fmt.Errorf("starlark %q: entry function %q not defined in %s", o.name, o.entry, filename)
	}
	entryFn, ok := entryVal.(starlark.Callable)
	if !ok {
		return nil, fmt.Errorf("starlark %q: entry %q is %s, expected callable function", o.name, o.entry, entryVal.Type())
	}

	return &Transformer{
		name:     o.name,
		entryFn:  entryFn,
		maxSteps: o.maxSteps,
		logger:   o.logger,
	}, nil
}

// Name returns the transformer's module name.
func (t *Transformer) Name() string {
	return t.name
}

// Process invokes the compiled Starlark entry function with a mutable packet
// proxy and translates the return value into a module.Action.
func (t *Transformer) Process(ctx context.Context, pkt *packet.Packet) (*packet.Packet, module.Action, error) {
	if pkt == nil {
		return nil, module.Drop, fmt.Errorf("starlark %q: nil packet", t.name)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, module.Drop, err
		}
	}

	thread := &starlark.Thread{
		Name: t.name,
		Print: func(_ *starlark.Thread, msg string) {
			t.logger.Debug("starlark transform print", "module", t.name, "msg", msg)
		},
	}
	if t.maxSteps > 0 {
		thread.SetMaxExecutionSteps(t.maxSteps)
	}

	sp := &starlarkPacket{pkt: pkt}
	ret, err := starlark.Call(thread, t.entryFn, starlark.Tuple{sp}, nil)
	if err != nil {
		return nil, module.Drop, fmt.Errorf("starlark %q: %w", t.name, err)
	}

	switch v := ret.(type) {
	case actionValue:
		if module.Action(v) == module.Drop {
			return nil, module.Drop, nil
		}
		return pkt, module.Continue, nil
	case starlark.NoneType:
		return pkt, module.Continue, nil
	case starlark.Bool:
		if !bool(v) {
			return nil, module.Drop, nil
		}
		return pkt, module.Continue, nil
	case *starlarkPacket:
		return v.pkt, module.Continue, nil
	default:
		return nil, module.Drop, fmt.Errorf("starlark %q: invalid return type %s (expected CONTINUE, DROP, bool, None, or packet)", t.name, ret.Type())
	}
}

func transformPredeclared() starlark.StringDict {
	return starlark.StringDict{
		"CONTINUE":   actionValue(module.Continue),
		"DROP":       actionValue(module.Drop),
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
	return starlark.String(hex.EncodeToString([]byte(data))), nil
}

func builtinHexDecode(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var encoded string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "data", &encoded); err != nil {
		return nil, err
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
	if idx < 0 {
		idx += len(data)
	}
	if idx < 0 || idx >= len(data) {
		return nil, fmt.Errorf("byte_at: index %d out of range for length %d", idx, len(data))
	}
	return starlark.MakeInt(int(data[idx])), nil
}

func builtinBytes(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var items starlark.Iterable
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "values", &items); err != nil {
		return nil, err
	}
	iter := items.Iterate()
	defer iter.Done()

	var out []byte
	var v starlark.Value
	for i := 0; iter.Next(&v); i++ {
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
