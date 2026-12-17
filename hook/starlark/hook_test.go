package starlark_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/hook"
	starlarkhook "github.com/mazdakn/darkoob/hook/starlark"
)

func newTestEvent(spec hook.EventSpec, mod string) *hook.Event {
	ev, err := hook.NewRunner(spec).NewEvent(spec.Name, mod)
	if err != nil {
		panic(err)
	}
	return ev
}

func TestHookInspectAllowDenyAndMeta(t *testing.T) {
	h, err := starlarkhook.New(
		starlarkhook.WithName("client-gate"),
		starlarkhook.WithCode(`
def hook(ctx):
    if ctx.event != "client_accept" or ctx.module != "edge":
        return DENY
    if not ctx.has_cap("read") or ctx.has_cap("write"):
        return DENY
    if not ctx.has("client_ip"):
        return DENY
    if ctx.client_ip == "10.0.0.99" or ctx.client_port < 1024:
        return DENY
    if byte_at(ctx.payload, 0) == 0x58:
        return False
    ctx.set_meta("accepted_ip", ctx.client_ip)
    ctx.set_meta("port", ctx.get("client_port"))
    ctx.set_meta("hex", hex_encode(ctx.payload))
    ctx.set_meta("temp", "gone")
    ctx.del_meta("temp")
    ctx.set_meta("field_count", len(ctx.keys()))
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if h.Name() != "client-gate" {
		t.Fatalf("Name() = %q; want client-gate", h.Name())
	}

	spec := hook.EventSpec{Name: "client_accept", Capabilities: hook.CapRead | hook.CapMeta | hook.CapVerdict}

	// Allowed case.
	ev := newTestEvent(spec, "edge").
		WithField("client_ip", "10.0.0.5").
		WithField("client_port", 50000).
		WithField("payload", []byte("hi"))
	act, err := h.Run(context.Background(), ev.Context())
	if err != nil {
		t.Fatalf("Run allow: %v", err)
	}
	if act != hook.Allow {
		t.Fatalf("act = %v; want Allow", act)
	}
	if v, _ := ev.GetMeta("accepted_ip"); v != "10.0.0.5" {
		t.Errorf("meta[accepted_ip] = %v; want 10.0.0.5", v)
	}
	if v, _ := ev.GetMeta("port"); v != 50000 {
		t.Errorf("meta[port] = %v; want 50000", v)
	}
	if v, _ := ev.GetMeta("hex"); v != "6869" {
		t.Errorf("meta[hex] = %v; want 6869", v)
	}
	if _, ok := ev.GetMeta("temp"); ok {
		t.Errorf("expected temp meta to be deleted")
	}
	if v, _ := ev.GetMeta("field_count"); v != 3 {
		t.Errorf("meta[field_count] = %v; want 3", v)
	}

	// Denied by IP.
	denied := newTestEvent(spec, "edge").
		WithField("client_ip", "10.0.0.99").
		WithField("client_port", 50000).
		WithField("payload", []byte("hi"))
	act, err = h.Run(context.Background(), denied.Context())
	if err != nil || act != hook.Deny {
		t.Fatalf("Run denied IP = (%v, %v); want (Deny, nil)", act, err)
	}

	// Denied by bool False.
	deniedPayload := newTestEvent(spec, "edge").
		WithField("client_ip", "10.0.0.5").
		WithField("client_port", 50000).
		WithField("payload", []byte("X-bad"))
	act, err = h.Run(context.Background(), deniedPayload.Context())
	if err != nil || act != hook.Deny {
		t.Fatalf("Run denied payload = (%v, %v); want (Deny, nil)", act, err)
	}
}

func TestHookCustomEntryFileAndNoneReturn(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "on_event.star")
	src := `
def on_client(ctx):
    prev = ctx.get_meta("prev", "none")
    ctx.set_meta("seen", prev + ":" + ctx.fields["user"])
`
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	h, err := starlarkhook.New(
		starlarkhook.WithName("tagger"),
		starlarkhook.WithFile(path),
		starlarkhook.WithEntry("on_client"),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ev := newTestEvent(hook.EventSpec{Name: "custom", Capabilities: hook.CapRead | hook.CapMeta | hook.CapVerdict}, "mod").
		WithField("user", "alice")
	act, err := h.Run(context.Background(), ev.Context())
	if err != nil || act != hook.Allow {
		t.Fatalf("Run = (%v, %v); want (Allow, nil)", act, err)
	}
	if v, _ := ev.GetMeta("seen"); v != "none:alice" {
		t.Fatalf("meta[seen] = %v; want none:alice", v)
	}
}

func TestHookCapabilitiesEnforced(t *testing.T) {
	cases := []struct {
		name string
		spec hook.EventSpec
		code string
	}{
		{
			name: "write field rejected without CapWrite",
			spec: hook.EventSpec{Name: "client_accept", Capabilities: hook.CapRead | hook.CapMeta | hook.CapVerdict},
			code: `def hook(ctx):
    ctx.client_ip = "1.2.3.4"
    return ALLOW`,
		},
		{
			name: "ctx.set rejected without CapWrite",
			spec: hook.EventSpec{Name: "client_accept", Capabilities: hook.CapRead | hook.CapMeta | hook.CapVerdict},
			code: `def hook(ctx):
    ctx.set("client_ip", "1.2.3.4")
    return ALLOW`,
		},
		{
			name: "write outside WritableFields allowlist rejected",
			spec: hook.EventSpec{
				Name:           "packet",
				Capabilities:   hook.CapAll,
				WritableFields: []string{"payload"},
			},
			code: `def hook(ctx):
    ctx.src = "1.2.3.4:1000"
    return ALLOW`,
		},
		{
			name: "read field rejected without CapRead",
			spec: hook.EventSpec{Name: "blind", Capabilities: hook.CapMeta},
			code: `def hook(ctx):
    _ = ctx.client_ip
    return ALLOW`,
		},
		{
			name: "read meta rejected without CapRead",
			spec: hook.EventSpec{Name: "write_only_meta", Capabilities: hook.CapMeta},
			code: `def hook(ctx):
    _ = ctx.get_meta("k")
    return ALLOW`,
		},
		{
			name: "write meta rejected without CapMeta",
			spec: hook.EventSpec{Name: "ro", Capabilities: hook.CapRead},
			code: `def hook(ctx):
    ctx.set_meta("k", "v")
    return ALLOW`,
		},
		{
			name: "del meta rejected without CapMeta",
			spec: hook.EventSpec{Name: "ro", Capabilities: hook.CapRead},
			code: `def hook(ctx):
    ctx.del_meta("k")
    return ALLOW`,
		},
		{
			name: "deny verdict rejected without CapVerdict",
			spec: hook.EventSpec{Name: "observe", Capabilities: hook.CapRead},
			code: `def hook(ctx):
    return DENY`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, err := starlarkhook.New(starlarkhook.WithName("cap-test"), starlarkhook.WithCode(tc.code))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			ev := newTestEvent(tc.spec, "mod").
				WithField("client_ip", "10.0.0.1").
				WithField("src", "10.0.0.1:1000").
				WithMeta(map[string]any{"k": "v"})
			act, err := h.Run(context.Background(), ev.Context())
			if !errors.Is(err, hook.ErrCapabilityDenied) || act != hook.Deny {
				t.Fatalf("Run = (%v, %v); want (Deny, ErrCapabilityDenied)", act, err)
			}
		})
	}

	// Verify dir(ctx) only exposes permitted attributes for CapRead | CapVerdict.
	dirHook, err := starlarkhook.New(starlarkhook.WithCode(`
def hook(ctx):
    attrs = dir(ctx)
    if "set" in attrs or "set_meta" in attrs or "del_meta" in attrs or "writable_fields" in attrs:
        return False
    if "fields" not in attrs or "meta" not in attrs or "capabilities" not in attrs:
        return False
    return ALLOW
`))
	if err != nil {
		t.Fatalf("New dirHook: %v", err)
	}
	roEv := newTestEvent(hook.EventSpec{Name: "observe", Capabilities: hook.CapRead | hook.CapVerdict}, "mod").
		WithField("a", 1)
	if act, err := dirHook.Run(context.Background(), roEv.Context()); err != nil || act != hook.Allow {
		t.Fatalf("dirHook = (%v, %v); want (Allow, nil)", act, err)
	}

	// Verify ctx.writable_fields, ctx.capabilities, ctx.meta, ctx.set, hex_decode, and bytes.
	inspectHook, err := starlarkhook.New(starlarkhook.WithCode(`
def hook(ctx):
    if ctx.capabilities != ["meta", "read", "verdict", "write"]:
        return False
    if ctx.meta["seed"] != "ok":
        return False
    raw = hex_decode("6869")
    if raw != bytes([0x68, 0x69]):
        return False
    ctx.set("payload", raw)
    if ctx.writable_fields != ["payload"]:
        return False
    return ALLOW
`))
	if err != nil {
		t.Fatalf("New inspectHook: %v", err)
	}
	wfEv := newTestEvent(hook.EventSpec{
		Name:           "packet",
		Capabilities:   hook.CapAll,
		WritableFields: []string{"payload"},
	}, "tx").WithMeta(map[string]any{"seed": "ok"})
	if act, err := inspectHook.Run(context.Background(), wfEv.Context()); err != nil || act != hook.Allow {
		t.Fatalf("inspectHook = (%v, %v); want (Allow, nil)", act, err)
	}
	if v, _ := wfEv.Field("payload"); v != "hi" {
		t.Fatalf("payload = %v; want hi", v)
	}

	// Unrestricted writable_fields is None; empty allowlist is [].
	wfCheckHook, err := starlarkhook.New(starlarkhook.WithCode(`
def hook(ctx):
    ctx.set_meta("wf_is_none", ctx.writable_fields == None)
    ctx.set_meta("wf_is_empty", ctx.writable_fields == [])
    return ALLOW
`))
	if err != nil {
		t.Fatalf("New wfCheckHook: %v", err)
	}
	unrestrictedEv := newTestEvent(hook.EventSpec{Name: "ev", Capabilities: hook.CapAll}, "m")
	if act, err := wfCheckHook.Run(context.Background(), unrestrictedEv.Context()); err != nil || act != hook.Allow {
		t.Fatalf("unrestricted wfCheck = (%v, %v)", act, err)
	}
	if v, _ := unrestrictedEv.GetMeta("wf_is_none"); v != true {
		t.Errorf("unrestricted wf_is_none = %v; want true", v)
	}

	emptyAllowEv := newTestEvent(hook.EventSpec{
		Name:           "ev",
		Capabilities:   hook.CapAll,
		WritableFields: []string{""},
	}, "m")
	if act, err := wfCheckHook.Run(context.Background(), emptyAllowEv.Context()); err != nil || act != hook.Allow {
		t.Fatalf("emptyAllow wfCheck = (%v, %v)", act, err)
	}
	if v, _ := emptyAllowEv.GetMeta("wf_is_empty"); v != true {
		t.Errorf("emptyAllow wf_is_empty = %v; want true", v)
	}
}

func TestHookStepLimitAndErrors(t *testing.T) {
	if _, err := starlarkhook.New(); err == nil {
		t.Fatal("expected error without code or file")
	}
	if _, err := starlarkhook.New(starlarkhook.WithCode("x=1"), starlarkhook.WithFile("a.star")); err == nil {
		t.Fatal("expected error with both code and file")
	}
	if _, err := starlarkhook.New(starlarkhook.WithCode("x = 1")); err == nil {
		t.Fatal("expected error when entry function missing")
	}

	evSpec := hook.EventSpec{Name: "ev", Capabilities: hook.CapAll}

	// Step limit exceeded.
	h, err := starlarkhook.New(
		starlarkhook.WithName("heavy"),
		starlarkhook.WithMaxSteps(50),
		starlarkhook.WithCode(`
def hook(ctx):
    total = 0
    for i in range(1000):
        total += i
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := h.Run(context.Background(), newTestEvent(evSpec, "m").Context()); err == nil || !strings.Contains(err.Error(), "too many steps") {
		t.Fatalf("expected step limit error, got %v", err)
	}

	// Invalid return type.
	badRet, err := starlarkhook.New(starlarkhook.WithCode(`def hook(ctx): return 123`))
	if err != nil {
		t.Fatalf("New badRet: %v", err)
	}
	if _, err := badRet.Run(context.Background(), newTestEvent(evSpec, "m").Context()); err == nil || !strings.Contains(err.Error(), "invalid return type") {
		t.Fatalf("expected invalid return type error, got %v", err)
	}

	// Nil context.
	if _, err := badRet.Run(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil hook context")
	}

	// Zero or excessive max_steps rejected.
	if _, err := starlarkhook.New(starlarkhook.WithCode(`def hook(ctx): return ALLOW`), starlarkhook.WithMaxSteps(0)); err == nil {
		t.Fatal("expected error for max_steps == 0")
	}
	if _, err := starlarkhook.New(starlarkhook.WithCode(`def hook(ctx): return ALLOW`), starlarkhook.WithMaxSteps(100_000_000)); err == nil {
		t.Fatal("expected error for excessive max_steps")
	}

	// Oversized builtin calls rejected.
	oversizedCases := []struct {
		name string
		code string
	}{
		{"bytes", `def hook(ctx): return bytes([0] * 300000)`},
		{"hex_encode", `def hook(ctx): return hex_encode("a" * 300000)`},
		{"hex_decode", `def hook(ctx): return hex_decode("aa" * 300000)`},
	}
	for _, tc := range oversizedCases {
		t.Run("oversized_"+tc.name, func(t *testing.T) {
			hk, err := starlarkhook.New(starlarkhook.WithCode(tc.code))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if _, err := hk.Run(context.Background(), newTestEvent(evSpec, "m").Context()); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
				t.Fatalf("expected exceeds maximum error for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestHookConcurrency(t *testing.T) {
	h, err := starlarkhook.New(
		starlarkhook.WithName("concurrent"),
		starlarkhook.WithCode(`
def hook(ctx):
    ctx.set_meta("doubled", ctx.n * 2)
    return ctx.n % 2 == 0
`),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	evSpec := hook.EventSpec{Name: "ev", Capabilities: hook.CapRead | hook.CapMeta | hook.CapVerdict}

	var wg sync.WaitGroup
	for g := range 12 {
		id := g
		wg.Go(func() {
			for i := range 50 {
				n := id*100 + i
				ev := newTestEvent(evSpec, "m").WithField("n", n)
				act, err := h.Run(context.Background(), ev.Context())
				if err != nil {
					t.Errorf("Run: %v", err)
					return
				}
				want := hook.Allow
				if n%2 != 0 {
					want = hook.Deny
				}
				if act != want {
					t.Errorf("n=%d: act=%v; want %v", n, act, want)
					return
				}
				if v, _ := ev.GetMeta("doubled"); v != n*2 {
					t.Errorf("n=%d: doubled=%v; want %d", n, v, n*2)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestStarlarkHookFlowContext(t *testing.T) {
	h, err := starlarkhook.New(
		starlarkhook.WithName("flow-rw"),
		starlarkhook.WithCode(`
def hook(ctx):
    if not ctx.flow:
        ctx.set_meta("had_flow", False)
        return ALLOW
    tier = ctx.flow.get_meta("tier", "none")
    ctx.set_meta("seen_id", ctx.flow.id)
    ctx.set_meta("seen_state", ctx.flow.state)
    ctx.set_meta("seen_dir", ctx.flow.direction)
    ctx.set_meta("seen_tier", tier)
    ctx.flow.set_meta("reply_tag", tier + ":" + ctx.flow.direction)
    ctx.flow.del_meta("drop_me")
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("starlarkhook.New: %v", err)
	}

	r := hook.NewRunner(hook.EventSpec{Name: "packet", Capabilities: hook.CapAll})

	// Without flow attached, ctx.flow evaluates to None.
	evNoFlow, _ := r.NewEvent("packet", "pt")
	if act, err := h.Run(context.Background(), evNoFlow.Context()); err != nil || act != hook.Allow {
		t.Fatalf("Run(no flow) = (%v, %v)", act, err)
	}
	if v, _ := evNoFlow.GetMeta("had_flow"); v != false {
		t.Fatalf("had_flow = %v; want false", v)
	}

	// With flow attached, attributes and flow meta mutations propagate.
	ev, _ := r.NewEvent("packet", "pt")
	ev.WithFlow(hook.FlowInfo{
		ID:         42,
		State:      "established",
		Direction:  "reverse",
		FwdPackets: 1,
		RevPackets: 1,
	}, map[string]any{"tier": "gold", "drop_me": "bye"})

	if act, err := h.Run(context.Background(), ev.Context()); err != nil || act != hook.Allow {
		t.Fatalf("Run(with flow) = (%v, %v)", act, err)
	}
	if !ev.FlowMetaChanged() {
		t.Fatal("expected FlowMetaChanged() == true")
	}
	if fm := ev.FlowMeta(); fm["reply_tag"] != "gold:reverse" || fm["drop_me"] != nil {
		t.Fatalf("unexpected flow meta: %v", fm)
	}
	if v, _ := ev.GetMeta("seen_state"); v != "established" {
		t.Fatalf("seen_state = %v; want established", v)
	}

	// Capability check: CapRead-only context cannot call ctx.flow.set_meta.
	evRO, _ := r.NewEvent("packet", "pt")
	evRO.WithFlow(hook.FlowInfo{ID: 1, State: "new", Direction: "forward"}, nil)
	if _, err := h.Run(context.Background(), evRO.Context().Restrict(hook.CapRead)); !errors.Is(err, hook.ErrCapabilityDenied) {
		t.Fatalf("expected ErrCapabilityDenied on read-only flow.set_meta, got %v", err)
	}
}

func TestStarlarkHookCancelsMidExecutionOnContextCancel(t *testing.T) {
	h, err := starlarkhook.New(
		starlarkhook.WithName("slow"),
		starlarkhook.WithMaxSteps(10_000_000),
		starlarkhook.WithCode(`
def hook(ctx):
    total = 0
    for i in range(1000000):
        total += i
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()

	ev := newTestEvent(hook.EventSpec{Name: "ev", Capabilities: hook.CapAll}, "m")
	_, err = h.Run(ctx, ev.Context())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
}

func TestStarlarkHookFrozenDictsByteAtIndexAndPooledBudget(t *testing.T) {
	evSpec := hook.EventSpec{Name: "ev", Capabilities: hook.CapAll}

	for _, tc := range []struct {
		name string
		code string
	}{
		{"fields", `def hook(ctx): ctx.fields["a"] = 1; return ALLOW`},
		{"meta", `def hook(ctx): ctx.meta["a"] = 1; return ALLOW`},
		{"flow_meta", `def hook(ctx): ctx.flow.meta["a"] = 1; return ALLOW`},
	} {
		t.Run("frozen_"+tc.name, func(t *testing.T) {
			hk, err := starlarkhook.New(starlarkhook.WithCode(tc.code))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			ev := newTestEvent(evSpec, "m").WithField("x", 1)
			ev.WithFlow(hook.FlowInfo{ID: 1, State: "new", Direction: "forward"}, map[string]any{"k": "v"})
			if _, err := hk.Run(context.Background(), ev.Context()); err == nil || !strings.Contains(err.Error(), "frozen") {
				t.Fatalf("expected frozen dict error for %s, got %v", tc.name, err)
			}
		})
	}

	// byte_at reports original negative index when out of range.
	negHook, err := starlarkhook.New(starlarkhook.WithCode(`def hook(ctx): return byte_at("ab", -5) == 0`))
	if err != nil {
		t.Fatalf("New negHook: %v", err)
	}
	if _, err := negHook.Run(context.Background(), newTestEvent(evSpec, "m").Context()); err == nil || !strings.Contains(err.Error(), "index -5 out of range") {
		t.Fatalf("expected original negative index -5 in error, got %v", err)
	}

	// Pooled threads reset their per-invocation step budget accurately across many calls.
	budgetHook, err := starlarkhook.New(
		starlarkhook.WithMaxSteps(100),
		starlarkhook.WithCode(`
def hook(ctx):
    total = 0
    for i in range(5):
        total += i
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("New budgetHook: %v", err)
	}
	for iter := range 20 {
		if act, err := budgetHook.Run(context.Background(), newTestEvent(evSpec, "m").Context()); err != nil || act != hook.Allow {
			t.Fatalf("pooled call %d failed: act=%v err=%v", iter, act, err)
		}
	}
}
