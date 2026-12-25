package starlark

import (
	"context"
	"fmt"
	"log/slog"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/net/flow"
)

// Options configures a Starlark packet transformer or flow lifecycle hook.
// Zero values apply safe defaults.
type Options struct {
	Name     string
	Code     string
	HasCode  bool
	File     string
	Entry    string
	MaxSteps uint64
	Logger   *slog.Logger
}

func compileHook(opts Options, defaultName, defaultEntry string, predeclared starlark.StringDict) (*Script, error) {
	if opts.Name == "" {
		opts.Name = defaultName
	}
	if opts.Entry == "" {
		opts.Entry = defaultEntry
	}
	return CompileScript(ScriptConfig{
		Name:        opts.Name,
		Code:        opts.Code,
		HasCode:     opts.HasCode,
		File:        opts.File,
		Entry:       opts.Entry,
		MaxSteps:    opts.MaxSteps,
		Logger:      opts.Logger,
		Predeclared: predeclared,
	})
}

// OnCreate compiles a Starlark flow_create hook.
//
// Entry defaults to "on_create". Returning ALLOW, True, or None admits the
// flow; returning DENY or False drops the packet without creating the flow.
func OnCreate(opts Options) (flow.CreateHook, error) {
	script, err := compileHook(opts, "flow:on_create", "on_create", starlark.StringDict{
		"ALLOW": decision{label: "Allow", allow: true},
		"DENY":  decision{label: "Deny", allow: false},
	})
	if err != nil {
		return nil, err
	}

	return func(ctx context.Context, ev *flow.CreateEvent) (bool, error) {
		ret, err := script.Call(ctx, &createEventProxy{ev: ev})
		if err != nil {
			return false, err
		}
		return evalDecision(script.Name(), ret, "ALLOW, DENY, bool, or None")
	}, nil
}

// OnEstablished compiles a Starlark flow_established hook.
// Entry defaults to "on_established".
func OnEstablished(opts Options) (flow.EstablishedHook, error) {
	script, err := compileHook(opts, "flow:on_established", "on_established", nil)
	if err != nil {
		return nil, err
	}

	return func(ctx context.Context, f *flow.Flow) error {
		_, err := script.Call(ctx, &flowView{flow: f, writable: true})
		return err
	}, nil
}

// OnExpire compiles a Starlark flow_expire hook.
// Entry defaults to "on_expire".
func OnExpire(opts Options) (flow.ExpireHook, error) {
	script, err := compileHook(opts, "flow:on_expire", "on_expire", nil)
	if err != nil {
		return nil, err
	}

	return func(ctx context.Context, ev flow.ExpireEvent) error {
		state := ev.PrevState
		durMs := ev.Duration.Milliseconds()
		_, err := script.Call(ctx, &flowView{
			flow:       ev.Flow,
			state:      &state,
			durationMs: &durMs,
		})
		return err
	}, nil
}

// flowView exposes a *flow.Flow to Starlark scripts (used by flow lifecycle
// hooks and Transformer's pkt.flow).
type flowView struct {
	flow       *flow.Flow
	direction  *flow.Direction
	state      *flow.State
	durationMs *int64
	writable   bool
	isFrozen   func() bool
	frozen     bool
}

var (
	_ starlark.Value    = (*flowView)(nil)
	_ starlark.HasAttrs = (*flowView)(nil)
)

func (p *flowView) effectiveState() flow.State {
	if p.state != nil {
		return *p.state
	}
	return p.flow.State()
}

func (p *flowView) checkFrozen() bool {
	return p.frozen || (p.isFrozen != nil && p.isFrozen())
}

func (p *flowView) String() string {
	if p.direction != nil {
		return fmt.Sprintf("flow(id=%d, state=%q, direction=%q)", p.flow.ID(), p.effectiveState(), *p.direction)
	}
	return fmt.Sprintf("flow(id=%d, state=%q)", p.flow.ID(), p.effectiveState())
}
func (p *flowView) Type() string          { return "flow" }
func (p *flowView) Freeze()               { p.frozen = true }
func (p *flowView) Truth() starlark.Bool  { return starlark.True }
func (p *flowView) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: flow") }

func (p *flowView) AttrNames() []string {
	attrs := []string{
		"dst", "dst_ip", "dst_port", "fwd_bytes", "fwd_packets",
		"get_meta", "id", "meta", "proto", "rev_bytes", "rev_packets",
		"src", "src_ip", "src_port", "state",
	}
	if p.direction != nil {
		attrs = append(attrs, "direction")
	}
	if p.durationMs != nil {
		attrs = append(attrs, "duration_ms")
	}
	if p.writable {
		attrs = append(attrs, "del_meta", "set_meta")
	}
	return attrs
}

func (p *flowView) Attr(name string) (starlark.Value, error) {
	orig := p.flow.OrigTuple()
	if v, ok := tupleAttr(name, orig.Proto, orig.Src, orig.Dst); ok {
		return v, nil
	}
	switch name {
	case "id":
		return starlark.MakeUint64(uint64(p.flow.ID())), nil
	case "state":
		return starlark.String(p.effectiveState().String()), nil
	case "direction":
		if p.direction == nil {
			return nil, starlark.NoSuchAttrError("flow has no attribute \"direction\"")
		}
		return starlark.String(p.direction.String()), nil
	case "duration_ms":
		if p.durationMs == nil {
			return nil, starlark.NoSuchAttrError("flow has no attribute \"duration_ms\"")
		}
		return starlark.MakeInt64(*p.durationMs), nil
	case "fwd_packets":
		return starlark.MakeUint64(p.flow.FwdPackets()), nil
	case "fwd_bytes":
		return starlark.MakeUint64(p.flow.FwdBytes()), nil
	case "rev_packets":
		return starlark.MakeUint64(p.flow.RevPackets()), nil
	case "rev_bytes":
		return starlark.MakeUint64(p.flow.RevBytes()), nil
	case "meta":
		return frozenDict(p.flow.Meta()), nil
	case "get_meta":
		return metaGetBuiltin("flow.get_meta", p.flow.GetMeta), nil
	case "set_meta":
		if !p.writable {
			return nil, starlark.NoSuchAttrError("flow has no attribute \"set_meta\"")
		}
		return metaSetBuiltin("flow.set_meta", "flow", p.checkFrozen, p.flow.SetMeta), nil
	case "del_meta":
		if !p.writable {
			return nil, starlark.NoSuchAttrError("flow has no attribute \"del_meta\"")
		}
		return metaDelBuiltin("flow.del_meta", "flow", p.checkFrozen, p.flow.DelMeta), nil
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

func (p *createEventProxy) String() string       { return fmt.Sprintf("flow_create(id=%d)", p.ev.ID) }
func (p *createEventProxy) Type() string         { return "flow_create" }
func (p *createEventProxy) Freeze()              { p.frozen = true }
func (p *createEventProxy) Truth() starlark.Bool { return starlark.True }
func (p *createEventProxy) Hash() (uint32, error) {
	return 0, fmt.Errorf("unhashable type: flow_create")
}

func (p *createEventProxy) AttrNames() []string {
	return []string{
		"del_meta", "dst", "dst_ip", "dst_port", "get_meta",
		"id", "meta", "payload", "proto", "set_meta", "size",
		"src", "src_ip", "src_port",
	}
}

func (p *createEventProxy) Attr(name string) (starlark.Value, error) {
	if v, ok := tupleAttr(name, p.ev.Tuple.Proto, p.ev.Tuple.Src, p.ev.Tuple.Dst); ok {
		return v, nil
	}
	switch name {
	case "id":
		return starlark.MakeUint64(uint64(p.ev.ID)), nil
	case "payload":
		return starlark.String(p.ev.Payload), nil
	case "size":
		return starlark.MakeInt(p.ev.Size), nil
	case "meta":
		return frozenDict(p.ev.Meta()), nil
	case "get_meta":
		return metaGetBuiltin("flow_create.get_meta", p.ev.GetMeta), nil
	case "set_meta":
		return metaSetBuiltin("flow_create.set_meta", "flow_create event", func() bool { return p.frozen }, p.ev.SetMeta), nil
	case "del_meta":
		return metaDelBuiltin("flow_create.del_meta", "flow_create event", func() bool { return p.frozen }, p.ev.DelMeta), nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("flow_create has no attribute %q", name))
	}
}
