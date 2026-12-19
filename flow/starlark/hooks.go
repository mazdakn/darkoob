// Package starlark provides sandboxed Starlark lifecycle hooks for flow.Table
// (on_create, on_established, on_expire) and a reusable Starlark Flow view.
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

// ValidateOnCreate validates opts and compiles the on_create Starlark hook
// without side effects.
func ValidateOnCreate(opts Options) error {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	_, err := OnCreate(opts)
	return err
}

// ValidateOnEstablished validates opts and compiles the on_established Starlark
// hook without side effects.
func ValidateOnEstablished(opts Options) error {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	_, err := OnEstablished(opts)
	return err
}

// ValidateOnExpire validates opts and compiles the on_expire Starlark hook
// without side effects.
func ValidateOnExpire(opts Options) error {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	_, err := OnExpire(opts)
	return err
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
		_, err := script.Call(ctx, &FlowView{Flow: f, Writable: true})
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
		state := ev.PrevState
		durMs := ev.Duration.Milliseconds()
		_, err := script.Call(ctx, &FlowView{
			Flow:       ev.Flow,
			State:      &state,
			DurationMs: &durMs,
		})
		return err
	}, nil
}

// FlowView exposes a *flow.Flow to Starlark scripts (used by flow lifecycle
// hooks and transform/starlark's pkt.flow).
type FlowView struct {
	Flow       *flow.Flow
	Direction  *flow.Direction
	State      *flow.State
	DurationMs *int64
	Writable   bool
	IsFrozen   func() bool
	frozen     bool
}

var (
	_ starlark.Value    = (*FlowView)(nil)
	_ starlark.HasAttrs = (*FlowView)(nil)
)

func (p *FlowView) effectiveState() flow.State {
	if p.State != nil {
		return *p.State
	}
	return p.Flow.State()
}

func (p *FlowView) checkFrozen() bool {
	return p.frozen || (p.IsFrozen != nil && p.IsFrozen())
}

func (p *FlowView) String() string {
	if p.Direction != nil {
		return fmt.Sprintf("flow(id=%d, state=%q, direction=%q)", p.Flow.ID(), p.effectiveState(), *p.Direction)
	}
	return fmt.Sprintf("flow(id=%d, state=%q)", p.Flow.ID(), p.effectiveState())
}
func (p *FlowView) Type() string          { return "flow" }
func (p *FlowView) Freeze()               { p.frozen = true }
func (p *FlowView) Truth() starlark.Bool  { return starlark.True }
func (p *FlowView) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: flow") }

func (p *FlowView) AttrNames() []string {
	attrs := []string{
		"dst", "dst_ip", "dst_port", "flow_id", "fwd_bytes", "fwd_packets",
		"get_meta", "id", "meta", "proto", "rev_bytes", "rev_packets",
		"src", "src_ip", "src_port", "state",
	}
	if p.Direction != nil {
		attrs = append(attrs, "direction")
	}
	if p.DurationMs != nil {
		attrs = append(attrs, "duration_ms")
	}
	if p.Writable {
		attrs = append(attrs, "del_meta", "set_meta")
	}
	return attrs
}

func (p *FlowView) Attr(name string) (starlark.Value, error) {
	orig := p.Flow.OrigTuple()
	switch name {
	case "id", "flow_id":
		return starlark.MakeUint64(uint64(p.Flow.ID())), nil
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
		return starlark.String(p.effectiveState().String()), nil
	case "direction":
		if p.Direction == nil {
			return nil, starlark.NoSuchAttrError("flow has no attribute \"direction\"")
		}
		return starlark.String(p.Direction.String()), nil
	case "duration_ms":
		if p.DurationMs == nil {
			return nil, starlark.NoSuchAttrError("flow has no attribute \"duration_ms\"")
		}
		return starlark.MakeInt64(*p.DurationMs), nil
	case "fwd_packets":
		return starlark.MakeUint64(p.Flow.FwdPackets()), nil
	case "fwd_bytes":
		return starlark.MakeUint64(p.Flow.FwdBytes()), nil
	case "rev_packets":
		return starlark.MakeUint64(p.Flow.RevPackets()), nil
	case "rev_bytes":
		return starlark.MakeUint64(p.Flow.RevBytes()), nil
	case "meta":
		return starutil.FrozenDict(p.Flow.Meta()), nil
	case "get_meta":
		return starutil.MetaGetBuiltin("flow.get_meta", p.Flow.GetMeta), nil
	case "set_meta":
		if !p.Writable {
			return nil, starlark.NoSuchAttrError("flow has no attribute \"set_meta\"")
		}
		return starutil.MetaSetBuiltin("flow.set_meta", "flow", p.checkFrozen, p.Flow.SetMeta), nil
	case "del_meta":
		if !p.Writable {
			return nil, starlark.NoSuchAttrError("flow has no attribute \"del_meta\"")
		}
		return starutil.MetaDelBuiltin("flow.del_meta", "flow", p.checkFrozen, p.Flow.DelMeta), nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("flow has no attribute %q", name))
	}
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
		return starutil.MetaGetBuiltin("flow_create.get_meta", p.ev.GetMeta), nil
	case "set_meta":
		return starutil.MetaSetBuiltin("flow_create.set_meta", "flow_create event", func() bool { return p.frozen }, p.ev.SetMeta), nil
	case "del_meta":
		return starutil.MetaDelBuiltin("flow_create.del_meta", "flow_create event", func() bool { return p.frozen }, p.ev.DelMeta), nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("flow_create has no attribute %q", name))
	}
}
