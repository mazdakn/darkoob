package hook_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mazdakn/darkoob/hook"
)

type funcHook struct {
	name string
	fn   func(context.Context, *hook.Context) (hook.Action, error)
}

func (f *funcHook) Name() string { return f.name }
func (f *funcHook) Run(ctx context.Context, hctx *hook.Context) (hook.Action, error) {
	if f.fn == nil {
		return hook.Allow, nil
	}
	return f.fn(ctx, hctx)
}

func newTestHook(name string, fn func(context.Context, *hook.Context) (hook.Action, error)) hook.Hook {
	return &funcHook{name: name, fn: fn}
}

func newTestEvent(spec hook.EventSpec, mod string) *hook.Event {
	ev, err := hook.NewRunner(spec).NewEvent(spec.Name, mod)
	if err != nil {
		panic(err)
	}
	return ev
}

func TestActionString(t *testing.T) {
	if hook.Allow.String() != "Allow" {
		t.Errorf("Allow.String() = %q", hook.Allow.String())
	}
	if hook.Deny.String() != "Deny" {
		t.Errorf("Deny.String() = %q", hook.Deny.String())
	}
	if hook.Action(99).String() != "Action(99)" {
		t.Errorf("Action(99).String() = %q", hook.Action(99).String())
	}
}

func TestCapabilitiesParsingAndFormatting(t *testing.T) {
	if hook.CapNone.String() != "none" {
		t.Errorf("CapNone.String() = %q; want none", hook.CapNone.String())
	}
	if got := (hook.CapRead | hook.CapVerdict).String(); got != "read|verdict" {
		t.Errorf("String() = %q; want read|verdict", got)
	}
	for _, name := range []string{"read", "meta", "write", "verdict"} {
		c, ok := hook.ParseCapability(name)
		if !ok || !hook.CapAll.Has(c) {
			t.Errorf("ParseCapability(%q) = (%v, %v)", name, c, ok)
		}
	}
	if _, ok := hook.ParseCapability("nonexistent"); ok {
		t.Error("ParseCapability(nonexistent) expected false")
	}
}

func TestEventFieldsAndMeta(t *testing.T) {
	spec := hook.EventSpec{Name: "client_accept", Capabilities: hook.CapRead | hook.CapMeta | hook.CapVerdict}
	ev := newTestEvent(spec, "edge").
		WithField("client_ip", "127.0.0.1").
		WithField("client_port", 12345).
		WithField("payload", []byte("hi")).
		WithField("nested", map[string]any{"k": "v"}).
		WithField("tags", []string{"a", "b"})

	hctx := ev.Context()
	if hctx.Event() != "client_accept" || hctx.Module() != "edge" {
		t.Fatalf("unexpected event/module: %q / %q", hctx.Event(), hctx.Module())
	}
	if !hctx.HasField("client_ip") || hctx.HasField("missing") {
		t.Fatal("HasField mismatch")
	}
	if v, ok := hctx.Field("client_ip"); !ok || v != "127.0.0.1" {
		t.Fatalf("Field(client_ip) = (%v, %v)", v, ok)
	}
	if got := hctx.FieldKeys(); !slices.Equal(got, []string{"client_ip", "client_port", "nested", "payload", "tags"}) {
		t.Fatalf("FieldKeys = %v", got)
	}

	// Reading mutable values through Context must return cloned copies.
	rawPayload, _ := hctx.Field("payload")
	rawPayload.([]byte)[0] = 'Z'
	if orig, _ := ev.Field("payload"); string(orig.([]byte)) != "hi" {
		t.Fatal("mutating Field() slice affected Event backing buffer")
	}

	if err := hctx.SetMeta("role", "vip"); err != nil {
		t.Fatalf("SetMeta(role): %v", err)
	}
	if err := hctx.SetMeta("temp", 1); err != nil {
		t.Fatalf("SetMeta(temp): %v", err)
	}
	if err := hctx.DelMeta("temp"); err != nil {
		t.Fatalf("DelMeta(temp): %v", err)
	}
	if v, ok := hctx.GetMeta("role"); !ok || v != "vip" {
		t.Fatalf("GetMeta(role) = (%v, %v)", v, ok)
	}
	if _, ok := hctx.GetMeta("temp"); ok {
		t.Fatal("expected temp meta to be deleted")
	}
	if v, ok := ev.GetMeta("role"); !ok || v != "vip" {
		t.Fatalf("ev.GetMeta(role) = (%v, %v)", v, ok)
	}
}

func TestContextCapabilityEnforcement(t *testing.T) {
	// CapNone denies all read and write operations.
	noneEv := newTestEvent(hook.EventSpec{Name: "observe", Capabilities: hook.CapNone}, "mod").
		WithField("secret", "abc").
		WithMeta(map[string]any{"m": "1"})
	noneCtx := noneEv.Context()

	if noneCtx.Fields() != nil {
		t.Error("expected Fields() == nil without CapRead")
	}
	if noneCtx.Meta() != nil {
		t.Error("expected Meta() == nil without CapRead")
	}
	if _, ok := noneCtx.Field("secret"); ok {
		t.Error("expected Field() == false without CapRead")
	}
	if _, ok := noneCtx.GetMeta("m"); ok {
		t.Error("expected GetMeta() == false without CapRead")
	}
	if err := noneCtx.SetField("secret", "x"); !errors.Is(err, hook.ErrCapabilityDenied) {
		t.Errorf("SetField error = %v; want ErrCapabilityDenied", err)
	}
	if err := noneCtx.SetMeta("m", "2"); !errors.Is(err, hook.ErrCapabilityDenied) {
		t.Errorf("SetMeta error = %v; want ErrCapabilityDenied", err)
	}
	if err := noneCtx.DelMeta("m"); !errors.Is(err, hook.ErrCapabilityDenied) {
		t.Errorf("DelMeta error = %v; want ErrCapabilityDenied", err)
	}

	// WritableFields allowlist enforces per-field write boundaries.
	pktEv := newTestEvent(hook.EventSpec{
		Name:           "packet",
		Capabilities:   hook.CapRead | hook.CapWrite,
		WritableFields: []string{"payload"},
	}, "tx").WithField("src", "1.2.3.4:1").WithField("payload", []byte("hi"))
	pktCtx := pktEv.Context()

	if err := pktCtx.SetField("payload", []byte("bye")); err != nil {
		t.Fatalf("SetField(payload): %v", err)
	}
	if err := pktCtx.SetField("src", "9.9.9.9:1"); !errors.Is(err, hook.ErrCapabilityDenied) {
		t.Fatalf("SetField(src) = %v; want ErrCapabilityDenied", err)
	}
	if !slices.Equal(pktEv.ChangedKeys(), []string{"payload"}) {
		t.Fatalf("ChangedKeys = %v; want [payload]", pktEv.ChangedKeys())
	}
}

type closableHook struct {
	name   string
	closed atomic.Int32
}

func (c *closableHook) Name() string { return c.name }
func (c *closableHook) Run(_ context.Context, _ *hook.Context) (hook.Action, error) {
	return hook.Allow, nil
}
func (c *closableHook) Close() error {
	c.closed.Add(1)
	return nil
}

func TestRunnerOrderShortCircuitCapsAndClose(t *testing.T) {
	acceptSpec := hook.EventSpec{Name: "client_accept", Capabilities: hook.CapRead | hook.CapMeta | hook.CapVerdict}
	closeSpec := hook.EventSpec{Name: "client_close", Capabilities: hook.CapRead}
	r := hook.NewRunner(acceptSpec, closeSpec)

	if err := r.Add("", newTestHook("a", nil)); err == nil {
		t.Fatal("expected error for empty event")
	}
	if err := r.Add("client_accept", nil); err == nil {
		t.Fatal("expected error for nil hook")
	}
	if err := r.Add("unknown_event", newTestHook("a", nil)); err == nil {
		t.Fatal("expected error for unsupported event")
	}

	if r.Has("client_accept") {
		t.Fatal("expected Has(client_accept) == false before Add")
	}

	var order []string
	h1 := newTestHook("h1", func(_ context.Context, hctx *hook.Context) (hook.Action, error) {
		order = append(order, "h1")
		if err := hctx.SetMeta("step1", "ok"); err != nil {
			return hook.Deny, err
		}
		return hook.Allow, nil
	})
	h2 := newTestHook("h2", func(_ context.Context, hctx *hook.Context) (hook.Action, error) {
		order = append(order, "h2")
		if v, _ := hctx.GetMeta("step1"); v != "ok" {
			t.Errorf("h2 did not see step1 meta")
		}
		if ip, _ := hctx.Field("ip"); ip == "blocked" {
			return hook.Deny, nil
		}
		return hook.Allow, nil
	})
	h3 := newTestHook("h3", func(_ context.Context, _ *hook.Context) (hook.Action, error) {
		order = append(order, "h3")
		return hook.Allow, nil
	})

	shared := &closableHook{name: "shared"}
	for _, item := range []struct {
		ev string
		h  hook.Hook
	}{
		{"client_accept", h1},
		{"client_accept", h2},
		{"client_accept", h3},
		{"client_accept", shared},
		{"client_close", shared},
	} {
		if err := r.Add(item.ev, item.h); err != nil {
			t.Fatalf("Add: %v", err)
		}
	}

	if !r.Has("client_accept") {
		t.Fatal("expected Has(client_accept) == true")
	}

	// Allow path runs all hooks in order.
	ev1 := newTestEvent(acceptSpec, "srv").WithField("ip", "1.2.3.4")
	act, err := r.Run(context.Background(), ev1)
	if err != nil || act != hook.Allow {
		t.Fatalf("Run allow = (%v, %v); want (Allow, nil)", act, err)
	}
	if !slices.Equal(order, []string{"h1", "h2", "h3"}) {
		t.Fatalf("order = %v; want [h1 h2 h3]", order)
	}

	// Deny path short-circuits before h3.
	order = nil
	ev2 := newTestEvent(acceptSpec, "srv").WithField("ip", "blocked")
	act, err = r.Run(context.Background(), ev2)
	if err != nil || act != hook.Deny {
		t.Fatalf("Run deny = (%v, %v); want (Deny, nil)", act, err)
	}
	if !slices.Equal(order, []string{"h1", "h2"}) {
		t.Fatalf("order = %v; want [h1 h2]", order)
	}

	// Runner enforces CapVerdict: returning Deny on read-only client_close fails.
	roRunner := hook.NewRunner(closeSpec)
	_ = roRunner.Add("client_close", newTestHook("bad-deny", func(_ context.Context, _ *hook.Context) (hook.Action, error) {
		return hook.Deny, nil
	}))
	// Even if caller passes CapAll on Event, Runner intersects with closeSpec (CapRead).
	overPriv := newTestEvent(hook.EventSpec{Name: "client_close", Capabilities: hook.CapAll}, "srv")
	if act, err := roRunner.Run(context.Background(), overPriv); !errors.Is(err, hook.ErrCapabilityDenied) || act != hook.Deny {
		t.Fatalf("Run read-only deny = (%v, %v); want (Deny, ErrCapabilityDenied)", act, err)
	}

	// Error path returns error and Deny.
	errRunner := hook.NewRunner()
	wantErr := errors.New("boom")
	_ = errRunner.Add("ev", newTestHook("fail", func(_ context.Context, _ *hook.Context) (hook.Action, error) {
		return hook.Allow, wantErr
	}))
	act, err = errRunner.Run(context.Background(), newTestEvent(hook.EventSpec{Name: "ev", Capabilities: hook.CapAll}, "m"))
	if !errors.Is(err, wantErr) || act != hook.Deny {
		t.Fatalf("Run error = (%v, %v); want (Deny, boom)", act, err)
	}

	// Close deduplicates shared closable hooks.
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if shared.closed.Load() != 1 {
		t.Fatalf("shared hook closed %d times; want 1", shared.closed.Load())
	}
}

func TestRunnerConcurrency(t *testing.T) {
	evSpec := hook.EventSpec{Name: "ev", Capabilities: hook.CapRead | hook.CapMeta | hook.CapVerdict}
	r := hook.NewRunner(evSpec)
	var calls atomic.Int64
	_ = r.Add("ev", newTestHook("count", func(_ context.Context, hctx *hook.Context) (hook.Action, error) {
		calls.Add(1)
		if err := hctx.SetMeta("seen", true); err != nil {
			return hook.Deny, err
		}
		return hook.Allow, nil
	}))

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 50 {
				ev := newTestEvent(evSpec, "m").WithField("k", "v")
				act, err := r.Run(context.Background(), ev)
				if err != nil || act != hook.Allow {
					t.Errorf("Run = (%v, %v)", act, err)
					return
				}
			}
		})
	}
	wg.Wait()
	if calls.Load() != 800 {
		t.Fatalf("calls = %d; want 800", calls.Load())
	}
}

func TestWritableFieldsEdgeCasesAndRestrict(t *testing.T) {
	// Nil Event builders must be safe no-ops.
	var nilEv *hook.Event
	if nilEv.WithField("k", "v") != nil || nilEv.WithMeta(map[string]any{"k": "v"}) != nil {
		t.Fatal("nil Event With* builders must return nil")
	}

	// WritableFields containing only empty strings must NOT flip to unrestricted.
	emptyAllow := newTestEvent(hook.EventSpec{
		Name:           "ev",
		Capabilities:   hook.CapWrite,
		WritableFields: []string{""},
	}, "m").Context()
	if wf := emptyAllow.WritableFields(); wf == nil || len(wf) != 0 {
		t.Fatalf("WritableFields() = %#v; want non-nil empty slice", wf)
	}
	if err := emptyAllow.SetField("payload", "x"); !errors.Is(err, hook.ErrCapabilityDenied) {
		t.Fatalf("SetField on empty allowlist = %v; want ErrCapabilityDenied", err)
	}

	// Disjoint WritableFields intersection between Event and Runner yields non-nil empty [].
	r := hook.NewRunner(hook.EventSpec{
		Name:           "packet",
		Capabilities:   hook.CapAll,
		WritableFields: []string{"payload"},
	})
	var seenWF []string
	var sawNonNil bool
	_ = r.Add("packet", newTestHook("check-wf", func(_ context.Context, hctx *hook.Context) (hook.Action, error) {
		seenWF = hctx.WritableFields()
		sawNonNil = seenWF != nil
		if err := hctx.SetField("payload", "x"); !errors.Is(err, hook.ErrCapabilityDenied) {
			return hook.Deny, errors.New("expected ErrCapabilityDenied on disjoint intersection")
		}
		return hook.Allow, nil
	}))
	disjointEv := newTestEvent(hook.EventSpec{
		Name:           "packet",
		Capabilities:   hook.CapAll,
		WritableFields: []string{"src"},
	}, "tx")
	if act, err := r.Run(context.Background(), disjointEv); err != nil || act != hook.Allow {
		t.Fatalf("Run disjoint = (%v, %v); want (Allow, nil)", act, err)
	}
	if !sawNonNil || len(seenWF) != 0 {
		t.Fatalf("disjoint WritableFields() = %#v; want non-nil empty []string{}", seenWF)
	}

	// hook.Restrict attenuates per-hook capabilities, cannot escalate, and deduplicates Close.
	shared := &closableHook{name: "shared"}
	r2 := hook.NewRunner(hook.EventSpec{Name: "packet", Capabilities: hook.CapAll})
	_ = r2.Add("packet", hook.Restrict(hook.Restrict(newTestHook("audit", func(_ context.Context, hctx *hook.Context) (hook.Action, error) {
		if hctx.Capabilities() != hook.CapRead {
			t.Errorf("restricted caps = %v; want read", hctx.Capabilities())
		}
		if err := hctx.SetField("payload", "x"); !errors.Is(err, hook.ErrCapabilityDenied) {
			return hook.Deny, errors.New("expected write denied")
		}
		return hook.Allow, nil
	}), hook.CapRead), hook.CapAll))
	_ = r2.Add("packet", hook.Restrict(shared, hook.CapRead))
	_ = r2.Add("packet", hook.Restrict(shared, hook.CapMeta))

	ev, err := r2.NewEvent("packet", "tx")
	if err != nil {
		t.Fatalf("Runner.NewEvent: %v", err)
	}
	if act, err := r2.Run(context.Background(), ev); err != nil || act != hook.Allow {
		t.Fatalf("Run restricted = (%v, %v); want (Allow, nil)", act, err)
	}

	// Restricted hook returning Deny without CapVerdict fails with ErrCapabilityDenied.
	r3 := hook.NewRunner(hook.EventSpec{Name: "packet", Capabilities: hook.CapAll})
	_ = r3.Add("packet", hook.Restrict(newTestHook("deny-attempt", func(_ context.Context, _ *hook.Context) (hook.Action, error) {
		return hook.Deny, nil
	}), hook.CapRead))
	ev3, _ := r3.NewEvent("packet", "tx")
	if act, err := r3.Run(context.Background(), ev3); !errors.Is(err, hook.ErrCapabilityDenied) || act != hook.Deny {
		t.Fatalf("restricted deny = (%v, %v); want (Deny, ErrCapabilityDenied)", act, err)
	}

	// Closing r2 closes shared underlying hook exactly once despite two Restrict wrappers.
	if err := r2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if shared.closed.Load() != 1 {
		t.Fatalf("shared.closed = %d; want 1", shared.closed.Load())
	}
}

func TestFuncHookAndFlowContext(t *testing.T) {
	fh := hook.Func("", nil)
	if fh.Name() != "func" {
		t.Fatalf("default Func name = %q; want func", fh.Name())
	}
	if act, err := fh.Run(context.Background(), nil); err != nil || act != hook.Allow {
		t.Fatalf("nil fn Run = (%v, %v); want (Allow, nil)", act, err)
	}

	r := hook.NewRunner(hook.EventSpec{Name: "packet", Capabilities: hook.CapRead | hook.CapMeta})
	ev, err := r.NewEvent("packet", "pt")
	if err != nil {
		t.Fatalf("NewEvent: %v", err)
	}
	ev.WithFlow(hook.FlowInfo{
		ID:         7,
		State:      "established",
		Direction:  "reverse",
		FwdPackets: 3,
		RevPackets: 2,
	}, map[string]any{"tier": "gold"})

	hctx := ev.Context()
	if !hctx.HasFlow() {
		t.Fatal("expected HasFlow() == true")
	}
	info, ok := hctx.FlowInfo()
	if !ok || info.ID != 7 || info.State != "established" || info.Direction != "reverse" {
		t.Fatalf("FlowInfo = (%+v, %v)", info, ok)
	}
	if v, ok := hctx.GetFlowMeta("tier"); !ok || v != "gold" {
		t.Fatalf("GetFlowMeta(tier) = (%v, %v)", v, ok)
	}
	if err := hctx.SetFlowMeta("inspected", true); err != nil {
		t.Fatalf("SetFlowMeta: %v", err)
	}
	if !ev.FlowMetaChanged() {
		t.Fatal("expected FlowMetaChanged() == true")
	}
	if err := hctx.DelFlowMeta("tier"); err != nil {
		t.Fatalf("DelFlowMeta: %v", err)
	}
	fm := ev.FlowMeta()
	if fm["inspected"] != true || fm["tier"] != nil {
		t.Fatalf("unexpected FlowMeta: %v", fm)
	}

	// Read-only context cannot mutate flow metadata.
	ro := hctx.Restrict(hook.CapRead)
	if err := ro.SetFlowMeta("k", "v"); !errors.Is(err, hook.ErrCapabilityDenied) {
		t.Fatalf("expected ErrCapabilityDenied, got %v", err)
	}

	// Nil runner Add returns an error instead of panicking.
	var nilRunner *hook.Runner
	if err := nilRunner.Add("packet", fh); err == nil {
		t.Fatal("expected error calling Add on nil Runner")
	}
}
