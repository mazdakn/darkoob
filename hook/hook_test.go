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

func TestContextFieldsMetaAndClone(t *testing.T) {
	hctx := hook.NewContext("client_accept", "edge").
		WithField("client_ip", "127.0.0.1").
		WithFields(map[string]any{
			"client_port": 12345,
			"payload":     []byte("hi"),
			"nested":      map[string]any{"k": "v"},
			"tags":        []string{"a", "b"},
		})

	if hctx.Event != "client_accept" || hctx.Module != "edge" {
		t.Fatalf("unexpected event/module: %q / %q", hctx.Event, hctx.Module)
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

	hctx.SetMeta("role", "vip")
	hctx.SetMeta("temp", 1)
	hctx.DelMeta("temp")
	if v, ok := hctx.GetMeta("role"); !ok || v != "vip" {
		t.Fatalf("GetMeta(role) = (%v, %v)", v, ok)
	}
	if _, ok := hctx.GetMeta("temp"); ok {
		t.Fatal("expected temp meta to be deleted")
	}
	if got := hctx.MetaKeys(); !slices.Equal(got, []string{"role"}) {
		t.Fatalf("MetaKeys = %v", got)
	}

	cloned := hctx.Clone()
	cloned.Fields["payload"].([]byte)[0] = 'X'
	cloned.Fields["nested"].(map[string]any)["k"] = "mutated"
	cloned.SetMeta("role", "guest")

	if string(hctx.Fields["payload"].([]byte)) != "hi" {
		t.Fatal("Clone did not deep-copy []byte field")
	}
	if hctx.Fields["nested"].(map[string]any)["k"] != "v" {
		t.Fatal("Clone did not deep-copy nested map")
	}
	if v, _ := hctx.GetMeta("role"); v != "vip" {
		t.Fatal("Clone did not copy Meta map")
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

func TestRunnerOrderShortCircuitAndClose(t *testing.T) {
	r := hook.NewRunner("client_accept", "client_close")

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

	if r.Has("client_accept") {
		t.Fatal("expected Has(client_accept) == false before Add")
	}

	var order []string
	h1 := hook.NewFunc("h1", func(_ context.Context, hctx *hook.Context) (hook.Action, error) {
		order = append(order, "h1")
		hctx.SetMeta("step1", "ok")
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
	ctx1 := hook.NewContext("client_accept", "srv").WithField("ip", "1.2.3.4")
	act, err := r.Run(context.Background(), ctx1)
	if err != nil || act != hook.Allow {
		t.Fatalf("Run allow = (%v, %v); want (Allow, nil)", act, err)
	}
	if !slices.Equal(order, []string{"h1", "h2", "h3"}) {
		t.Fatalf("order = %v; want [h1 h2 h3]", order)
	}

	// Deny path short-circuits before h3.
	order = nil
	ctx2 := hook.NewContext("client_accept", "srv").WithField("ip", "blocked")
	act, err = r.Run(context.Background(), ctx2)
	if err != nil || act != hook.Deny {
		t.Fatalf("Run deny = (%v, %v); want (Deny, nil)", act, err)
	}
	if !slices.Equal(order, []string{"h1", "h2"}) {
		t.Fatalf("order = %v; want [h1 h2]", order)
	}

	// Error path returns error and Deny.
	errRunner := hook.NewRunner()
	wantErr := errors.New("boom")
	_ = errRunner.Add("ev", hook.NewFunc("fail", func(_ context.Context, _ *hook.Context) (hook.Action, error) {
		return hook.Allow, wantErr
	}))
	act, err = errRunner.Run(context.Background(), hook.NewContext("ev", "m"))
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
	r := hook.NewRunner("ev")
	var calls atomic.Int64
	_ = r.Add("ev", hook.NewFunc("count", func(_ context.Context, hctx *hook.Context) (hook.Action, error) {
		calls.Add(1)
		hctx.SetMeta("seen", true)
		return hook.Allow, nil
	}))

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 50 {
				hctx := hook.NewContext("ev", "m").WithField("k", "v")
				act, err := r.Run(context.Background(), hctx)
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
