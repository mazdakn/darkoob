package starlark

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sync"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/net/flow"
)

// Options configures a Starlark packet transformer or flow lifecycle hook.
// Zero values apply safe defaults.
type Options struct {
	Name          string
	Code          string
	File          string
	Entry         string
	MaxSteps      uint64
	CompileBudget *uint64
	Logger        *slog.Logger
}

// OnCreate compiles a Starlark flow_create hook.
//
// Entry defaults to "on_create". Returning ALLOW, True, or None admits the
// flow; returning DENY or False drops the packet without creating the flow.
func OnCreate(opts Options) (flow.CreateHook, error) {
	script, err := compileOptions(opts, "flow:on_create", "on_create", starlark.StringDict{
		"ALLOW": decision{label: "Allow", allow: true},
		"DENY":  decision{label: "Deny", allow: false},
	})
	if err != nil {
		return nil, err
	}

	var proxyPool sync.Pool
	return func(ctx context.Context, ev *flow.CreateEvent) (bool, error) {
		if ev == nil {
			return false, fmt.Errorf("starlark %q: nil create event", script.Name())
		}
		var proxy *createEventProxy
		if v := proxyPool.Get(); v != nil {
			proxy = v.(*createEventProxy)
			proxy.ev = ev
		} else {
			proxy = &createEventProxy{ev: ev}
		}
		ret, err := script.Call(ctx, proxy)
		frozen := proxy.frozen
		proxy.ev = nil
		if !frozen {
			proxyPool.Put(proxy)
		}
		if err != nil {
			return false, err
		}
		return evalDecision(script.Name(), ret, "ALLOW, DENY, bool, or None")
	}, nil
}

// OnEstablished compiles a Starlark flow_established hook.
// Entry defaults to "on_established".
func OnEstablished(opts Options) (flow.EstablishedHook, error) {
	script, err := compileOptions(opts, "flow:on_established", "on_established", nil)
	if err != nil {
		return nil, err
	}

	var proxyPool sync.Pool
	return func(ctx context.Context, f *flow.Flow) error {
		var proxy *flowView
		if v := proxyPool.Get(); v != nil {
			proxy = v.(*flowView)
			proxy.flow = f
		} else {
			proxy = &flowView{flow: f, writable: true}
		}
		_, err := script.Call(ctx, proxy)
		frozen := proxy.frozen
		proxy.flow = nil
		if !frozen {
			proxyPool.Put(proxy)
		}
		return err
	}, nil
}

// OnExpire compiles a Starlark flow_expire hook.
// Entry defaults to "on_expire".
func OnExpire(opts Options) (flow.ExpireHook, error) {
	script, err := compileOptions(opts, "flow:on_expire", "on_expire", nil)
	if err != nil {
		return nil, err
	}

	var proxyPool sync.Pool
	return func(ctx context.Context, ev flow.ExpireEvent) error {
		var proxy *flowView
		if v := proxyPool.Get(); v != nil {
			proxy = v.(*flowView)
		} else {
			proxy = &flowView{hasState: true, hasDuration: true}
		}
		proxy.flow = ev.Flow
		proxy.state = ev.PrevState
		proxy.durationMs = ev.Duration.Milliseconds()
		_, err := script.Call(ctx, proxy)
		frozen := proxy.frozen
		proxy.flow = nil
		if !frozen {
			proxyPool.Put(proxy)
		}
		return err
	}, nil
}

// flowView exposes a *flow.Flow to Starlark scripts (used by flow lifecycle
// hooks and Transformer's pkt.flow).
type flowView struct {
	flow         *flow.Flow
	direction    flow.Direction
	state        flow.State
	durationMs   int64
	hasDirection bool
	hasState     bool
	hasDuration  bool
	writable     bool
	parentFrozen *bool
	frozen       bool
	metaFns      metaBuiltins
}

func (p *flowView) GetMeta(key string) (any, bool) { return p.flow.GetMeta(key) }
func (p *flowView) SetMeta(key string, val any)    { p.flow.SetMeta(key, val) }
func (p *flowView) DelMeta(key string)             { p.flow.DelMeta(key) }

var (
	_ starlark.Value    = (*flowView)(nil)
	_ starlark.HasAttrs = (*flowView)(nil)
)

func (p *flowView) effectiveState() flow.State {
	if p.hasState {
		return p.state
	}
	return p.flow.State()
}

func (p *flowView) String() string {
	if p.hasDirection {
		return fmt.Sprintf("flow(id=%d, state=%q, direction=%q)", p.flow.ID(), p.effectiveState(), p.direction)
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
	if p.hasDirection {
		attrs = append(attrs, "direction")
	}
	if p.hasDuration {
		attrs = append(attrs, "duration_ms")
	}
	if p.writable {
		attrs = append(attrs, "del_meta", "set_meta")
	}
	slices.Sort(attrs)
	return attrs
}

func (p *flowView) Attr(name string) (starlark.Value, error) {
	orig := p.flow.OrigTuple()
	if v, ok := tupleAttr(name, orig.Proto, orig.Src, orig.Dst); ok {
		return v, nil
	}
	switch name {
	case "meta":
		return frozenDict(p.flow.Meta()), nil
	case "get_meta", "set_meta", "del_meta":
		return p.metaFns.attr(name, "flow", p.writable, &p.frozen, p.parentFrozen, p)
	case "id":
		return starlark.MakeUint64(uint64(p.flow.ID())), nil
	case "state":
		return starlark.String(p.effectiveState().String()), nil
	case "direction":
		if !p.hasDirection {
			return nil, starlark.NoSuchAttrError("flow has no attribute \"direction\"")
		}
		return starlark.String(p.direction.String()), nil
	case "duration_ms":
		if !p.hasDuration {
			return nil, starlark.NoSuchAttrError("flow has no attribute \"duration_ms\"")
		}
		return starlark.MakeInt64(p.durationMs), nil
	case "fwd_packets":
		return starlark.MakeUint64(p.flow.FwdPackets()), nil
	case "fwd_bytes":
		return starlark.MakeUint64(p.flow.FwdBytes()), nil
	case "rev_packets":
		return starlark.MakeUint64(p.flow.RevPackets()), nil
	case "rev_bytes":
		return starlark.MakeUint64(p.flow.RevBytes()), nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("flow has no attribute %q", name))
	}
}

// createEventProxy exposes *flow.CreateEvent to Starlark on_create hooks.
type createEventProxy struct {
	ev      *flow.CreateEvent
	frozen  bool
	metaFns metaBuiltins
}

func (p *createEventProxy) GetMeta(key string) (any, bool) { return p.ev.GetMeta(key) }
func (p *createEventProxy) SetMeta(key string, val any)    { p.ev.SetMeta(key, val) }
func (p *createEventProxy) DelMeta(key string)             { p.ev.DelMeta(key) }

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
	case "meta":
		return frozenDict(p.ev.Meta()), nil
	case "get_meta", "set_meta", "del_meta":
		return p.metaFns.attr(name, "flow_create", true, &p.frozen, nil, p)
	case "id":
		return starlark.MakeUint64(uint64(p.ev.ID)), nil
	case "payload":
		return starlark.String(p.ev.Payload), nil
	case "size":
		return starlark.MakeInt(p.ev.Size), nil
	default:
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("flow_create has no attribute %q", name))
	}
}
