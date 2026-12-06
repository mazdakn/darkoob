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

func TestEventFieldsMetaAndClone(t *testing.T) {
	spec := hook.EventSpec{Name: "client_accept", Capabilities: hook.CapRead | hook.CapMeta | hook.CapVerdict}
	ev := hook.NewEvent(spec, "edge").
		WithField("client_ip", "127.0.0.1").
		WithFields(map[string]any{
			"client_port": 12345,
			"payload":     []byte("hi"),
			"nested":      map[string]any{"k": "v"},
			"tags":        []string{"a", "b"},
		})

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
	if got := hctx.MetaKeys(); !slices.Equal(got, []string{"role"}) {
		t.Fatalf("MetaKeys = %v", got)
	}

	cloned := ev.Clone()
	clonedPayload, _ := cloned.Field("payload")
	clonedPayload.([]byte)[0] = 'X'
	clonedNested, _ := cloned.Field("nested")
	clonedNested.(map[string]any)["k"] = "mutated"
	_ = cloned.Context().SetMeta("role", "guest")

	if orig, _ := ev.Field("payload"); string(orig.([]byte)) != "hi" {
		t.Fatal("Clone did not deep-copy []byte field")
	}
	if orig, _ := ev.Field("nested"); orig.(map[string]any)["k"] != "v" {
		t.Fatal("Clone did not deep-copy nested map")
	}
	if v, _ := ev.GetMeta("role"); v != "vip" {
		t.Fatal("Clone did not copy Meta map")
	}
}

func TestContextCapabilityEnforcement(t *testing.T) {
	// CapNone denies all read and write operations.
	noneEv := hook.NewEvent(hook.EventSpec{Name: "observe", Capabilities: hook.CapNone}, "mod").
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
	pktEv := hook.NewEvent(hook.EventSpec{
		Name:           "packet",
		Capabilities:   hook.CapRead | hook.CapWrite,
		WritableFields: []string{"payload"},
	}, "tx").WithField("src", "1.2.3.4:1").WithField("payload", []byte("hi"))
	pktCtx := pktEv.Context()

	if !pktCtx.CanWriteField("payload") || pktCtx.CanWriteField("src") {
		t.Fatalf("unexpected CanWriteField results: payload=%v src=%v", pktCtx.CanWriteField("payload"), pktCtx.CanWriteField("src"))
	}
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

	if err := r.Add("", hook.NewFunc("a", nil)); err == nil {
		t.Fatal("expected error for empty event")
	}
	if err := r.Add("client_accept", nil); err == nil {
		t.Fatal("expected error for nil hook")
	}
	if err := r.Add("unknown_event", hook.NewFunc("a", nil)); err == nil {
		t.Fatal("expected error for unsupported event")
	}
	if got := r.SupportedEvents(); !slices.Equal(got, []string{"client_accept", "client_close"}) {
		t.Fatalf("SupportedEvents = %v", got)
	}
	if specs := r.EventSpecs(); len(specs) != 2 || specs[0].Capabilities != (hook.CapRead|hook.CapMeta|hook.CapVerdict) || specs[1].Capabilities != hook.CapRead {
		t.Fatalf("EventSpecs = %+v", specs)
	}

	if r.Has("client_accept") {
		t.Fatal("expected Has(client_accept) == false before Add")
	}

	var order []string
	h1 := hook.NewFunc("h1", func(_ context.Context, hctx *hook.Context) (hook.Action, error) {
		order = append(order, "h1")
		if err := hctx.SetMeta("step1", "ok"); err != nil {
			return hook.Deny, err
		}
		return hook.Allow, nil
	})
	h2 := hook.NewFunc("h2", func(_ context.Context, hctx *hook.Context) (hook.Action, error) {
		order = append(order, "h2")
		if v, _ := hctx.GetMeta("step1"); v != "ok" {
			t.Errorf("h2 did not see step1 meta")
		}
		if ip, _ := hctx.Field("ip"); ip == "blocked" {
			return hook.Deny, nil
		}
		return hook.Allow, nil
	})
	h3 := hook.NewFunc("h3", func(_ context.Context, _ *hook.Context) (hook.Action, error) {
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
	ev1 := hook.NewEvent(acceptSpec, "srv").WithField("ip", "1.2.3.4")
	act, err := r.Run(context.Background(), ev1)
	if err != nil || act != hook.Allow {
		t.Fatalf("Run allow = (%v, %v); want (Allow, nil)", act, err)
	}
	if !slices.Equal(order, []string{"h1", "h2", "h3"}) {
		t.Fatalf("order = %v; want [h1 h2 h3]", order)
	}

	// Deny path short-circuits before h3.
	order = nil
	ev2 := hook.NewEvent(acceptSpec, "srv").WithField("ip", "blocked")
	act, err = r.Run(context.Background(), ev2)
	if err != nil || act != hook.Deny {
		t.Fatalf("Run deny = (%v, %v); want (Deny, nil)", act, err)
	}
	if !slices.Equal(order, []string{"h1", "h2"}) {
		t.Fatalf("order = %v; want [h1 h2]", order)
	}

	// Runner enforces CapVerdict: returning Deny on read-only client_close fails.
	roRunner := hook.NewRunner(closeSpec)
	_ = roRunner.Add("client_close", hook.NewFunc("bad-deny", func(_ context.Context, _ *hook.Context) (hook.Action, error) {
		return hook.Deny, nil
	}))
	// Even if caller passes CapAll on Event, Runner intersects with closeSpec (CapRead).
	overPriv := hook.NewEvent(hook.EventSpec{Name: "client_close", Capabilities: hook.CapAll}, "srv")
	if act, err := roRunner.Run(context.Background(), overPriv); !errors.Is(err, hook.ErrCapabilityDenied) || act != hook.Deny {
		t.Fatalf("Run read-only deny = (%v, %v); want (Deny, ErrCapabilityDenied)", act, err)
	}

	// Error path returns error and Deny.
	errRunner := hook.NewRunner()
	wantErr := errors.New("boom")
	_ = errRunner.Add("ev", hook.NewFunc("fail", func(_ context.Context, _ *hook.Context) (hook.Action, error) {
		return hook.Allow, wantErr
	}))
	act, err = errRunner.Run(context.Background(), hook.NewEvent(hook.EventSpec{Name: "ev", Capabilities: hook.CapAll}, "m"))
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
	_ = r.Add("ev", hook.NewFunc("count", func(_ context.Context, hctx *hook.Context) (hook.Action, error) {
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
				ev := hook.NewEvent(evSpec, "m").WithField("k", "v")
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
