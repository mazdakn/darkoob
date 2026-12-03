package starlark_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mazdakn/darkoob/hook"
	starlarkhook "github.com/mazdakn/darkoob/hook/starlark"
)

func TestHookInspectAllowDenyAndMeta(t *testing.T) {
	h, err := starlarkhook.New(
		starlarkhook.WithName("client-gate"),
		starlarkhook.WithCode(`
def hook(ctx):
    if ctx.event != "client_accept" or ctx.module != "edge":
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

	// Allowed case.
	hctx := hook.NewContext("client_accept", "edge").
		WithField("client_ip", "10.0.0.5").
		WithField("client_port", 50000).
		WithField("payload", []byte("hi"))
	act, err := h.Run(context.Background(), hctx)
	if err != nil {
		t.Fatalf("Run allow: %v", err)
	}
	if act != hook.Allow {
		t.Fatalf("act = %v; want Allow", act)
	}
	if v, _ := hctx.GetMeta("accepted_ip"); v != "10.0.0.5" {
		t.Errorf("meta[accepted_ip] = %v; want 10.0.0.5", v)
	}
	if v, _ := hctx.GetMeta("port"); v != 50000 {
		t.Errorf("meta[port] = %v; want 50000", v)
	}
	if v, _ := hctx.GetMeta("hex"); v != "6869" {
		t.Errorf("meta[hex] = %v; want 6869", v)
	}
	if _, ok := hctx.GetMeta("temp"); ok {
		t.Errorf("expected temp meta to be deleted")
	}
	if v, _ := hctx.GetMeta("field_count"); v != 3 {
		t.Errorf("meta[field_count] = %v; want 3", v)
	}

	// Denied by IP.
	denied := hook.NewContext("client_accept", "edge").
		WithField("client_ip", "10.0.0.99").
		WithField("client_port", 50000).
		WithField("payload", []byte("hi"))
	act, err = h.Run(context.Background(), denied)
	if err != nil || act != hook.Deny {
		t.Fatalf("Run denied IP = (%v, %v); want (Deny, nil)", act, err)
	}

	// Denied by bool False.
	deniedPayload := hook.NewContext("client_accept", "edge").
		WithField("client_ip", "10.0.0.5").
		WithField("client_port", 50000).
		WithField("payload", []byte("X-bad"))
	act, err = h.Run(context.Background(), deniedPayload)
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

	hctx := hook.NewContext("custom", "mod").WithField("user", "alice")
	act, err := h.Run(context.Background(), hctx)
	if err != nil || act != hook.Allow {
		t.Fatalf("Run = (%v, %v); want (Allow, nil)", act, err)
	}
	if v, _ := hctx.GetMeta("seen"); v != "none:alice" {
		t.Fatalf("meta[seen] = %v; want none:alice", v)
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
	if _, err := h.Run(context.Background(), hook.NewContext("ev", "m")); err == nil || !strings.Contains(err.Error(), "too many steps") {
		t.Fatalf("expected step limit error, got %v", err)
	}

	// Invalid return type.
	badRet, err := starlarkhook.New(starlarkhook.WithCode(`def hook(ctx): return 123`))
	if err != nil {
		t.Fatalf("New badRet: %v", err)
	}
	if _, err := badRet.Run(context.Background(), hook.NewContext("ev", "m")); err == nil || !strings.Contains(err.Error(), "invalid return type") {
		t.Fatalf("expected invalid return type error, got %v", err)
	}

	// Nil context.
	if _, err := badRet.Run(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil hook context")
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

	var wg sync.WaitGroup
	for g := range 12 {
		id := g
		wg.Go(func() {
			for i := range 50 {
				n := id*100 + i
				hctx := hook.NewContext("ev", "m").WithField("n", n)
				act, err := h.Run(context.Background(), hctx)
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
				if v, _ := hctx.GetMeta("doubled"); v != n*2 {
					t.Errorf("n=%d: doubled=%v; want %d", n, v, n*2)
					return
				}
			}
		})
	}
	wg.Wait()
}
