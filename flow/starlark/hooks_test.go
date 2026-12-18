package starlark_test

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/flow"
	flowstarlark "github.com/mazdakn/darkoob/flow/starlark"
	"github.com/mazdakn/darkoob/net/proto"
)

func TestFlowStarlarkLifecycleHooks(t *testing.T) {
	onCreate, err := flowstarlark.OnCreate(flowstarlark.Options{
		HasCode: true,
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

	onEstablished, err := flowstarlark.OnEstablished(flowstarlark.Options{
		HasCode: true,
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
	onExpire, err := flowstarlark.OnExpire(flowstarlark.Options{
		HasCode: true,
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
