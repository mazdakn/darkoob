// Package starlark provides sandboxed Starlark lifecycle hooks for flow.Table
// (on_create, on_established, on_expire).
package starlark

import (
	"context"
	"fmt"
	"log/slog"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/flow"
	"github.com/mazdakn/darkoob/internal/starutil"
)

// Options configures a Starlark flow lifecycle hook.
type Options struct {
	Name     string
	Code     string
	HasCode  bool
	File     string
	Entry    string
	MaxSteps uint64
	Logger   *slog.Logger
}

type verdictValue bool

var _ starlark.Value = verdictValue(false)

func (v verdictValue) String() string {
	if v {
		return "Allow"
	}
	return "Deny"
}
func (v verdictValue) Type() string         { return "flow_verdict" }
func (v verdictValue) Freeze()              {}
func (v verdictValue) Truth() starlark.Bool { return starlark.Bool(v) }
func (v verdictValue) Hash() (uint32, error) {
	if v {
		return 1, nil
	}
	return 2, nil
}

// OnCreate compiles a Starlark flow_create hook.
//
// Entry defaults to "on_create". Returning ALLOW, True, or None admits the
// flow; returning DENY or False drops the packet without creating the flow.
func OnCreate(opts Options) (flow.CreateHook, error) {
	if opts.Name == "" {
		opts.Name = "flow:on_create"
	}
	if opts.Entry == "" {
		opts.Entry = "on_create"
	}
	script, err := starutil.CompileScript(starutil.ScriptConfig{
		Name:     opts.Name,
		Code:     opts.Code,
		HasCode:  opts.HasCode,
		File:     opts.File,
		Entry:    opts.Entry,
		MaxSteps: opts.MaxSteps,
		Logger:   opts.Logger,
		Predeclared: starlark.StringDict{
			"ALLOW": verdictValue(true),
			"DENY":  verdictValue(false),
		},
	})
	if err != nil {
		return nil, err
	}

	return func(ctx context.Context, ev *flow.CreateEvent) (bool, error) {
		ret, err := script.Call(ctx, &createEventProxy{ev: ev})
		if err != nil {
			return false, err
		}
		switch v := ret.(type) {
		case verdictValue:
			return bool(v), nil
		case starlark.NoneType:
			return true, nil
		case starlark.Bool:
			return bool(v), nil
		default:
			return false, fmt.Errorf("starlark %q: invalid return type %s (expected ALLOW, DENY, bool, or None)", script.Name(), ret.Type())
		}
	}, nil
}

// OnEstablished compiles a Starlark flow_established hook.
// Entry defaults to "on_established".
func OnEstablished(opts Options) (flow.EstablishedHook, error) {
	if opts.Name == "" {
		opts.Name = "flow:on_established"
	}
	if opts.Entry == "" {
		opts.Entry = "on_established"
	}
	script, err := starutil.CompileScript(starutil.ScriptConfig{
		Name:     opts.Name,
		Code:     opts.Code,
		HasCode:  opts.HasCode,
		File:     opts.File,
		Entry:    opts.Entry,
		MaxSteps: opts.MaxSteps,
		Logger:   opts.Logger,
	})
	if err != nil {
		return nil, err
	}

	return func(ctx context.Context, f *flow.Flow) error {
		_, err := script.Call(ctx, &flowProxy{f: f, writable: true})
		return err
	}, nil
}

// OnExpire compiles a Starlark flow_expire hook.
// Entry defaults to "on_expire".
func OnExpire(opts Options) (flow.ExpireHook, error) {
	if opts.Name == "" {
		opts.Name = "flow:on_expire"
	}
	if opts.Entry == "" {
		opts.Entry = "on_expire"
	}
	script, err := starutil.CompileScript(starutil.ScriptConfig{
		Name:     opts.Name,
		Code:     opts.Code,
		HasCode:  opts.HasCode,
		File:     opts.File,
		Entry:    opts.Entry,
		MaxSteps: opts.MaxSteps,
		Logger:   opts.Logger,
	})
	if err != nil {
		return nil, err
	}

	return func(ctx context.Context, ev flow.ExpireEvent) error {
		_, err := script.Call(ctx, &expireEventProxy{ev: ev})
		return err
	}, nil
}

// createEventProxy exposes *flow.CreateEvent to Starlark on_create hooks.
type createEventProxy struct {
	ev     *flow.CreateEvent
	frozen bool
}

var (
	_ starlark.Value    = (*createEventProxy)(nil)
	_ starlark.HasAttrs = (*createEventProxy)(nil)
)

func (p *createEventProxy) String() string        { return fmt.Sprintf("flow_create(id=%d)", p.ev.ID) }
func (p *createEventProxy) Type() string          { return "flow_create" }
func (p *createEventProxy) Freeze()               { p.frozen = true }
func (p *createEventProxy) Truth() starlark.Bool  { return starlark.True }
func (p *createEventProxy) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: flow_create") }

func (p *createEventProxy) AttrNames() []string {
	return []string{
		"del_meta", "dst", "dst_ip", "dst_port", "flow_id", "get_meta",
		"id", "meta", "payload", "proto", "set_meta", "size",
		"src", "src_ip", "src_port",
	}
}

func (p *createEventProxy) Attr(name string) (starlark.Value, error) {
	switch name {
	case "id", "flow_id":
		return starlark.MakeUint64(uint64(p.ev.ID)), nil
	case "proto":
		return starlark.String(p.ev.Tuple.Proto.String()), nil
	case "src":
		return starlark.String(p.ev.Tuple.Src.String()), nil
	case "src_ip":
		return starlark.String(p.ev.Tuple.Src.Addr().String()), nil
	case "src_port":
		return starlark.MakeInt(int(p.ev.Tuple.Src.Port())), nil
	case "dst":
		return starlark.String(p.ev.Tuple.Dst.String()), nil
	case "dst_ip":
		return starlark.String(p.ev.Tuple.Dst.Addr().String()), nil
	case "dst_port":
		return starlark.MakeInt(int(p.ev.Tuple.Dst.Port())), nil
	case "payload":
		return starlark.String(p.ev.Payload), nil
	case "size":
		return starlark.MakeInt(p.ev.Size), nil
	case "meta":
		return starutil.FrozenDict(p.ev.Meta()), nil
	case "get_meta":
		return starlark.NewBuiltin("flow_create.get_meta", p.methodGetMeta), nil
	case "set_meta":
		return starlark.NewBuiltin("flow_create.set_meta", p.methodSetMeta), nil
	case "del_meta":
		return starlark.NewBuiltin("flow_create.del_meta", p.methodDelMeta), nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("flow_create has no attribute %q", name))
	}
}

func (p *createEventProxy) methodGetMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var key string
	var defVal starlark.Value = starlark.None
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "default?", &defVal); err != nil {
		return nil, err
	}
	v, ok := p.ev.GetMeta(key)
	if !ok {
		return defVal, nil
	}
	return starutil.FromGo(v), nil
}

func (p *createEventProxy) methodSetMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if p.frozen {
		return nil, fmt.Errorf("cannot modify frozen flow_create event")
	}
	var key string
	var val starlark.Value
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "value", &val); err != nil {
		return nil, err
	}
	if key == "" {
		return nil, fmt.Errorf("meta key must not be empty")
	}
	goVal, err := starutil.ToGo(val, nil)
	if err != nil {
		return nil, fmt.Errorf("set_meta(%q): %w", key, err)
	}
	p.ev.SetMeta(key, goVal)
	return starlark.None, nil
}

func (p *createEventProxy) methodDelMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if p.frozen {
		return nil, fmt.Errorf("cannot modify frozen flow_create event")
	}
	var key string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key); err != nil {
		return nil, err
	}
	p.ev.DelMeta(key)
	return starlark.None, nil
}

// flowProxy exposes *flow.Flow to Starlark on_established hooks.
type flowProxy struct {
	f        *flow.Flow
	writable bool
	frozen   bool
}

var (
	_ starlark.Value    = (*flowProxy)(nil)
	_ starlark.HasAttrs = (*flowProxy)(nil)
)

func (p *flowProxy) String() string        { return fmt.Sprintf("flow(id=%d, state=%q)", p.f.ID(), p.f.State()) }
func (p *flowProxy) Type() string          { return "flow" }
func (p *flowProxy) Freeze()               { p.frozen = true }
func (p *flowProxy) Truth() starlark.Bool  { return starlark.True }
func (p *flowProxy) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: flow") }

func (p *flowProxy) AttrNames() []string {
	return []string{
		"del_meta", "dst", "dst_ip", "dst_port", "flow_id", "fwd_bytes",
		"fwd_packets", "get_meta", "id", "meta", "proto", "rev_bytes",
		"rev_packets", "set_meta", "src", "src_ip", "src_port", "state",
	}
}

func (p *flowProxy) Attr(name string) (starlark.Value, error) {
	orig := p.f.OrigTuple()
	switch name {
	case "id", "flow_id":
		return starlark.MakeUint64(uint64(p.f.ID())), nil
	case "proto":
		return starlark.String(orig.Proto.String()), nil
	case "src":
		return starlark.String(orig.Src.String()), nil
	case "src_ip":
		return starlark.String(orig.Src.Addr().String()), nil
	case "src_port":
		return starlark.MakeInt(int(orig.Src.Port())), nil
	case "dst":
		return starlark.String(orig.Dst.String()), nil
	case "dst_ip":
		return starlark.String(orig.Dst.Addr().String()), nil
	case "dst_port":
		return starlark.MakeInt(int(orig.Dst.Port())), nil
	case "state":
		return starlark.String(p.f.State().String()), nil
	case "fwd_packets":
		return starlark.MakeUint64(p.f.FwdPackets()), nil
	case "fwd_bytes":
		return starlark.MakeUint64(p.f.FwdBytes()), nil
	case "rev_packets":
		return starlark.MakeUint64(p.f.RevPackets()), nil
	case "rev_bytes":
		return starlark.MakeUint64(p.f.RevBytes()), nil
	case "meta":
		return starutil.FrozenDict(p.f.Meta()), nil
	case "get_meta":
		return starlark.NewBuiltin("flow.get_meta", p.methodGetMeta), nil
	case "set_meta":
		if !p.writable {
			return nil, starlark.NoSuchAttrError("flow has no attribute \"set_meta\"")
		}
		return starlark.NewBuiltin("flow.set_meta", p.methodSetMeta), nil
	case "del_meta":
		if !p.writable {
			return nil, starlark.NoSuchAttrError("flow has no attribute \"del_meta\"")
		}
		return starlark.NewBuiltin("flow.del_meta", p.methodDelMeta), nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("flow has no attribute %q", name))
	}
}

func (p *flowProxy) methodGetMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var key string
	var defVal starlark.Value = starlark.None
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "default?", &defVal); err != nil {
		return nil, err
	}
	v, ok := p.f.GetMeta(key)
	if !ok {
		return defVal, nil
	}
	return starutil.FromGo(v), nil
}

func (p *flowProxy) methodSetMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if p.frozen {
		return nil, fmt.Errorf("cannot modify frozen flow")
	}
	var key string
	var val starlark.Value
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "value", &val); err != nil {
		return nil, err
	}
	if key == "" {
		return nil, fmt.Errorf("meta key must not be empty")
	}
	goVal, err := starutil.ToGo(val, nil)
	if err != nil {
		return nil, fmt.Errorf("set_meta(%q): %w", key, err)
	}
	p.f.SetMeta(key, goVal)
	return starlark.None, nil
}

func (p *flowProxy) methodDelMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if p.frozen {
		return nil, fmt.Errorf("cannot modify frozen flow")
	}
	var key string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key); err != nil {
		return nil, err
	}
	p.f.DelMeta(key)
	return starlark.None, nil
}

// expireEventProxy exposes flow.ExpireEvent to Starlark on_expire hooks.
type expireEventProxy struct {
	ev flow.ExpireEvent
}

var (
	_ starlark.Value    = (*expireEventProxy)(nil)
	_ starlark.HasAttrs = (*expireEventProxy)(nil)
)

func (p *expireEventProxy) String() string        { return fmt.Sprintf("flow_expire(id=%d)", p.ev.Flow.ID()) }
func (p *expireEventProxy) Type() string          { return "flow_expire" }
func (p *expireEventProxy) Freeze()               {}
func (p *expireEventProxy) Truth() starlark.Bool  { return starlark.True }
func (p *expireEventProxy) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: flow_expire") }

func (p *expireEventProxy) AttrNames() []string {
	return []string{
		"dst", "dst_ip", "dst_port", "duration_ms", "flow_id", "fwd_bytes",
		"fwd_packets", "get_meta", "id", "meta", "proto", "rev_bytes",
		"rev_packets", "src", "src_ip", "src_port", "state",
	}
}

func (p *expireEventProxy) Attr(name string) (starlark.Value, error) {
	if name == "state" {
		return starlark.String(p.ev.PrevState.String()), nil
	}
	if name == "duration_ms" {
		return starlark.MakeInt64(p.ev.Duration.Milliseconds()), nil
	}
	fp := flowProxy{f: p.ev.Flow, writable: false}
	return fp.Attr(name)
}
