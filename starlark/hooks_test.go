package starlark_test

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/net/flow"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/starlark"
)

func TestFlowStarlarkLifecycleHooks(t *testing.T) {
	onCreate, err := starlark.OnCreate(starlark.Options{
		Code: `
def on_create(ev):
    if ev.src_ip == "10.0.0.99" or ev.payload == "DENY":
        return DENY
    ev.set_meta("tier", "gold")
    ev.set_meta("tmp", "remove")
    ev.del_meta("tmp")
    return ALLOW
`,
	})
	if err != nil {
		t.Fatalf("OnCreate: %v", err)
	}

	onEstablished, err := starlark.OnEstablished(starlark.Options{
		Code: `
def on_established(f):
    tier = f.get_meta("tier", "none")
    f.set_meta("est_tag", tier + ":" + f.state)
`,
	})
	if err != nil {
		t.Fatalf("OnEstablished: %v", err)
	}

	var expireChecked atomic.Bool
	onExpire, err := starlark.OnExpire(starlark.Options{
		Code: `
def on_expire(ev):
    if ev.state != "established" or ev.fwd_packets != 1 or ev.rev_packets != 1:
        fail("unexpected expire state: " + ev.state)
    if ev.get_meta("est_tag") != "gold:established":
        fail("missing est_tag")
`,
	})
	if err != nil {
		t.Fatalf("OnExpire: %v", err)
	}

	tbl, err := flow.NewTable(flow.TableConfig{
		UDPTimeout:    50 * time.Millisecond,
		OnCreate:      []flow.CreateHook{onCreate},
		OnEstablished: []flow.EstablishedHook{onEstablished},
		OnExpire: []flow.ExpireHook{func(ctx context.Context, ev flow.ExpireEvent) error {
			if err := onExpire(ctx, ev); err != nil {
				t.Errorf("onExpire: %v", err)
				return err
			}
			expireChecked.Store(true)
			return nil
		}},
	})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}

	ctx := context.Background()

	// Denied flow.
	badTuple := flow.Tuple{
		Proto: proto.UDP,
		Src:   netip.MustParseAddrPort("10.0.0.99:1000"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:80"),
	}
	if f, _, allowed, err := tbl.Track(ctx, badTuple, 4, []byte("ok")); err != nil || allowed || f != nil {
		t.Fatalf("expected denied flow, got (%v, %v, %v)", f, allowed, err)
	}

	// Admitted flow -> established -> expired.
	fwd := flow.Tuple{
		Proto: proto.UDP,
		Src:   netip.MustParseAddrPort("10.0.0.1:2000"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:80"),
	}
	f, _, allowed, err := tbl.Track(ctx, fwd, 5, []byte("hello"))
	if err != nil || !allowed || f == nil {
		t.Fatalf("Track fwd: (%v, %v, %v)", f, allowed, err)
	}
	if v, ok := f.GetMeta("tier"); !ok || v != "gold" {
		t.Fatalf("tier = (%v, %v); want gold", v, ok)
	}
	if _, ok := f.GetMeta("tmp"); ok {
		t.Fatal("expected tmp meta to be deleted")
	}

	if _, _, _, err := tbl.Track(ctx, fwd.Reverse(), 5, []byte("reply")); err != nil {
		t.Fatalf("Track rev: %v", err)
	}
	if v, ok := f.GetMeta("est_tag"); !ok || v != "gold:established" {
		t.Fatalf("est_tag = (%v, %v); want gold:established", v, ok)
	}

	if err := tbl.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !expireChecked.Load() {
		t.Fatal("expected on_expire hook to run during Close")
	}
}

func TestFlowHookProxyAttrsAndReadOnlyExpire(t *testing.T) {
	onCreate, err := starlark.OnCreate(starlark.Options{
		Code: `
def on_create(ev):
    if not bool(ev) or type(ev) != "flow_create" or "flow_create(" not in str(ev):
        fail("unexpected create proxy")
    if "payload" not in dir(ev) or ev.id <= 0 or ev.size != 5 or len(ev.meta) != 0:
        fail("unexpected create attrs")
    ev.set_meta("k", "v")
    if ev.get_meta("k") != "v":
        fail("create get_meta failed")
    return ALLOW
`,
	})
	if err != nil {
		t.Fatalf("OnCreate: %v", err)
	}
	if _, err := onCreate(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil CreateEvent")
	}

	onEstablished, err := starlark.OnEstablished(starlark.Options{
		Code: `
def on_established(f):
    if not bool(f) or type(f) != "flow" or "flow(" not in str(f):
        fail("unexpected flow proxy")
    if "set_meta" not in dir(f) or f.id <= 0 or f.fwd_bytes != 5 or f.rev_bytes != 6:
        fail("unexpected flow attrs")
    if f.meta["k"] != "v":
        fail("missing meta in established hook")
    f.del_meta("k")
`,
	})
	if err != nil {
		t.Fatalf("OnEstablished: %v", err)
	}

	onExpire, err := starlark.OnExpire(starlark.Options{
		Code: `
def on_expire(ev):
    if "duration_ms" not in dir(ev) or "set_meta" in dir(ev):
        fail("unexpected expire dir")
    if ev.duration_ms < 0 or len(ev.meta) != 0:
        fail("unexpected expire attrs")
`,
	})
	if err != nil {
		t.Fatalf("OnExpire: %v", err)
	}

	badExpireWrite, err := starlark.OnExpire(starlark.Options{
		Code: `def on_expire(ev): ev.set_meta("x", 1)`,
	})
	if err != nil {
		t.Fatalf("OnExpire badExpireWrite: %v", err)
	}

	tbl, err := flow.NewTable(flow.TableConfig{
		OnCreate:      []flow.CreateHook{onCreate},
		OnEstablished: []flow.EstablishedHook{onEstablished},
		OnExpire:      []flow.ExpireHook{onExpire},
	})
	if err != nil {
		t.Fatalf("NewTable: %v", err)
	}

	ctx := context.Background()
	fwd := flow.Tuple{
		Proto: proto.UDP,
		Src:   netip.MustParseAddrPort("10.0.0.1:3000"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:80"),
	}
	f, _, allowed, err := tbl.Track(ctx, fwd, 5, []byte("hello"))
	if err != nil || !allowed {
		t.Fatalf("Track fwd: (%v, %v)", allowed, err)
	}
	if _, _, _, err := tbl.Track(ctx, fwd.Reverse(), 6, []byte("world!")); err != nil {
		t.Fatalf("Track rev: %v", err)
	}
	if err := badExpireWrite(ctx, flow.ExpireEvent{Flow: f, PrevState: flow.StateEstablished}); err == nil {
		t.Fatal("expected error calling set_meta on read-only expire flow view")
	}
	if err := tbl.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
