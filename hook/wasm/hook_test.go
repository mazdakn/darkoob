package wasm_test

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
	wasmhook "github.com/mazdakn/darkoob/hook/wasm"
)

func newTestEvent(spec hook.EventSpec, mod string) *hook.Event {
	ev, err := hook.NewRunner(spec).NewEvent(spec.Name, mod)
	if err != nil {
		panic(err)
	}
	return ev
}

func wasmFileOpt(t testing.TB, wasmBytes []byte) wasmhook.Option {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hook.wasm")
	if err := os.WriteFile(path, wasmBytes, 0o600); err != nil {
		t.Fatalf("write wasm file: %v", err)
	}
	return wasmhook.WithFile(path)
}

func TestWasmHookHostFunctionsAllowDenyAndMeta(t *testing.T) {
	h, err := wasmhook.New(
		wasmhook.WithName("client-check"),
		wasmFileOpt(t, buildClientCheckHookWasm()),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = h.Close() }()

	if h.Name() != "client-check" {
		t.Fatalf("Name() = %q; want client-check", h.Name())
	}

	spec := hook.EventSpec{Name: "client_accept", Capabilities: hook.CapRead | hook.CapMeta | hook.CapVerdict}

	// Allowed: client_port >= 1024 and payload doesn't start with 'X'.
	allowEv := newTestEvent(spec, "edge").
		WithField("client_port", 40000).
		WithField("payload", []byte("hello"))
	act, err := h.Run(context.Background(), allowEv.Context())
	if err != nil {
		t.Fatalf("Run allow: %v", err)
	}
	if act != hook.Allow {
		t.Fatalf("act = %v; want Allow", act)
	}
	if v, ok := allowEv.GetMeta("from"); !ok || v != "wasm" {
		t.Fatalf("meta[from] = (%v, %v); want (wasm, true)", v, ok)
	}

	// Denied: client_port < 1024.
	lowPortEv := newTestEvent(spec, "edge").
		WithField("client_port", 80).
		WithField("payload", []byte("hello"))
	act, err = h.Run(context.Background(), lowPortEv.Context())
	if err != nil || act != hook.Deny {
		t.Fatalf("Run low port = (%v, %v); want (Deny, nil)", act, err)
	}

	// Denied: payload starts with 'X' (0x58).
	badPayloadEv := newTestEvent(spec, "edge").
		WithField("client_port", 40000).
		WithField("payload", []byte("X-blocked"))
	act, err = h.Run(context.Background(), badPayloadEv.Context())
	if err != nil || act != hook.Deny {
		t.Fatalf("Run bad payload = (%v, %v); want (Deny, nil)", act, err)
	}
}

func TestWasmHookJSONAndEventHostCalls(t *testing.T) {
	h, err := wasmhook.New(
		wasmhook.WithName("json-inspector"),
		wasmFileOpt(t, buildJSONCopyHookWasm()),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = h.Close() }()

	ev := newTestEvent(hook.EventSpec{Name: "client_accept", Capabilities: hook.CapRead | hook.CapMeta | hook.CapVerdict}, "edge-udp").
		WithField("client_ip", "192.0.2.10")
	act, err := h.Run(context.Background(), ev.Context())
	if err != nil || act != hook.Allow {
		t.Fatalf("Run = (%v, %v); want (Allow, nil)", act, err)
	}

	evName, _ := ev.GetMeta("event")
	if evName != "client_accept" {
		t.Errorf("meta[event] = %q; want client_accept", evName)
	}
	mod, _ := ev.GetMeta("module")
	if mod != "edge-udp" {
		t.Errorf("meta[module] = %q; want edge-udp", mod)
	}
	rawJSON, _ := ev.GetMeta("json")
	if s, ok := rawJSON.(string); !ok || !strings.Contains(s, `"client_ip":"192.0.2.10"`) {
		t.Errorf("meta[json] = %v; expected JSON containing client_ip", rawJSON)
	}

	// Without CapRead, get_context_json must NOT leak fields.
	noReadEv := newTestEvent(hook.EventSpec{Name: "client_accept", Capabilities: hook.CapMeta}, "edge-udp").
		WithField("client_ip", "192.0.2.10")
	if act, err := h.Run(context.Background(), noReadEv.Context()); err != nil || act != hook.Allow {
		t.Fatalf("Run noReadFields = (%v, %v); want (Allow, nil)", act, err)
	}
	scopedJSON, _ := noReadEv.GetMeta("json")
	if s, ok := scopedJSON.(string); !ok || strings.Contains(s, "192.0.2.10") {
		t.Errorf("scoped JSON leaked unreadable field: %v", scopedJSON)
	}
}

func TestWasmHookCapabilityEnforcement(t *testing.T) {
	checkHook, err := wasmhook.New(
		wasmhook.WithName("client-check"),
		wasmFileOpt(t, buildClientCheckHookWasm()),
	)
	if err != nil {
		t.Fatalf("New client-check: %v", err)
	}
	defer func() { _ = checkHook.Close() }()

	// Missing CapRead fails with ErrCapabilityDenied.
	noRead := newTestEvent(hook.EventSpec{Name: "ev", Capabilities: hook.CapMeta | hook.CapVerdict}, "m").
		WithField("client_port", 40000).WithField("payload", []byte("hi"))
	if act, err := checkHook.Run(context.Background(), noRead.Context()); !errors.Is(err, hook.ErrCapabilityDenied) || act != hook.Deny {
		t.Fatalf("missing CapRead = (%v, %v); want (Deny, ErrCapabilityDenied)", act, err)
	}

	// Missing CapMeta fails with ErrCapabilityDenied when guest calls set_meta.
	noMeta := newTestEvent(hook.EventSpec{Name: "ev", Capabilities: hook.CapRead | hook.CapVerdict}, "m").
		WithField("client_port", 40000).WithField("payload", []byte("hi"))
	if act, err := checkHook.Run(context.Background(), noMeta.Context()); !errors.Is(err, hook.ErrCapabilityDenied) || act != hook.Deny {
		t.Fatalf("missing CapMeta = (%v, %v); want (Deny, ErrCapabilityDenied)", act, err)
	}

	// Missing CapVerdict fails with ErrCapabilityDenied when guest returns -1.
	noVerdict := newTestEvent(hook.EventSpec{Name: "ev", Capabilities: hook.CapRead | hook.CapMeta}, "m").
		WithField("client_port", 80).WithField("payload", []byte("hi"))
	if act, err := checkHook.Run(context.Background(), noVerdict.Context()); !errors.Is(err, hook.ErrCapabilityDenied) || act != hook.Deny {
		t.Fatalf("missing CapVerdict = (%v, %v); want (Deny, ErrCapabilityDenied)", act, err)
	}

	// Guest calling set_field (and ignoring -1 return) must fail closed without CapWrite.
	setFieldHook, err := wasmhook.New(
		wasmhook.WithName("set-field"),
		wasmFileOpt(t, buildSetFieldHookWasm()),
	)
	if err != nil {
		t.Fatalf("New set-field: %v", err)
	}
	defer func() { _ = setFieldHook.Close() }()

	roEv := newTestEvent(hook.EventSpec{Name: "client_accept", Capabilities: hook.CapRead | hook.CapMeta | hook.CapVerdict}, "edge").
		WithField("payload", []byte("orig"))
	if act, err := setFieldHook.Run(context.Background(), roEv.Context()); !errors.Is(err, hook.ErrCapabilityDenied) || act != hook.Deny {
		t.Fatalf("set_field without CapWrite = (%v, %v); want (Deny, ErrCapabilityDenied)", act, err)
	}
	if v, _ := roEv.Field("payload"); string(v.([]byte)) != "orig" {
		t.Fatalf("payload mutated despite capability denial: %v", v)
	}

	// Same guest succeeds when CapWrite allows "payload".
	rwEv := newTestEvent(hook.EventSpec{
		Name:           "packet",
		Capabilities:   hook.CapAll,
		WritableFields: []string{"payload"},
	}, "tx").WithField("payload", []byte("orig"))
	if act, err := setFieldHook.Run(context.Background(), rwEv.Context()); err != nil || act != hook.Allow {
		t.Fatalf("set_field with CapWrite = (%v, %v); want (Allow, nil)", act, err)
	}
	if v, _ := rwEv.Field("payload"); v != "new" {
		t.Fatalf("payload = %v; want new", v)
	}

	// Guest checking has_cap("write").
	hasCapHook, err := wasmhook.New(
		wasmhook.WithName("has-cap"),
		wasmFileOpt(t, buildHasCapHookWasm()),
	)
	if err != nil {
		t.Fatalf("New has-cap: %v", err)
	}
	defer func() { _ = hasCapHook.Close() }()

	withWrite := newTestEvent(hook.EventSpec{Name: "ev", Capabilities: hook.CapWrite | hook.CapVerdict}, "m")
	if act, err := hasCapHook.Run(context.Background(), withWrite.Context()); err != nil || act != hook.Allow {
		t.Fatalf("has_cap granted = (%v, %v); want (Allow, nil)", act, err)
	}
	withoutWrite := newTestEvent(hook.EventSpec{Name: "ev", Capabilities: hook.CapVerdict}, "m")
	if act, err := hasCapHook.Run(context.Background(), withoutWrite.Context()); err != nil || act != hook.Deny {
		t.Fatalf("has_cap missing = (%v, %v); want (Deny, nil)", act, err)
	}

	// Test has_field, get_meta, del_meta, set_field_int, and log host functions.
	fullOpsHook, err := wasmhook.New(
		wasmhook.WithName("full-ops"),
		wasmFileOpt(t, buildMetaAndFieldIntOpsHookWasm()),
	)
	if err != nil {
		t.Fatalf("New full-ops: %v", err)
	}
	defer func() { _ = fullOpsHook.Close() }()

	// Succeeds with CapAll.
	fullEv := newTestEvent(hook.EventSpec{Name: "packet", Capabilities: hook.CapAll}, "tx").
		WithField("dst_port", 80).
		WithMeta(map[string]any{"tmp": "val"})
	if act, err := fullOpsHook.Run(context.Background(), fullEv.Context()); err != nil || act != hook.Allow {
		t.Fatalf("full-ops CapAll = (%v, %v); want (Allow, nil)", act, err)
	}
	if v, _ := fullEv.Field("dst_port"); v != int64(8080) {
		t.Errorf("dst_port = %v; want 8080", v)
	}
	if _, ok := fullEv.GetMeta("tmp"); ok {
		t.Errorf("expected meta[tmp] to be deleted by del_meta")
	}

	// Fails without CapRead (has_field / get_meta).
	noReadOps := newTestEvent(hook.EventSpec{Name: "packet", Capabilities: hook.CapWrite | hook.CapMeta}, "tx").
		WithField("dst_port", 80).WithMeta(map[string]any{"tmp": "val"})
	if act, err := fullOpsHook.Run(context.Background(), noReadOps.Context()); !errors.Is(err, hook.ErrCapabilityDenied) || act != hook.Deny {
		t.Fatalf("full-ops without CapRead = (%v, %v); want (Deny, ErrCapabilityDenied)", act, err)
	}

	// Fails without CapMeta (del_meta).
	noMetaOps := newTestEvent(hook.EventSpec{Name: "packet", Capabilities: hook.CapRead | hook.CapWrite}, "tx").
		WithField("dst_port", 80).WithMeta(map[string]any{"tmp": "val"})
	if act, err := fullOpsHook.Run(context.Background(), noMetaOps.Context()); !errors.Is(err, hook.ErrCapabilityDenied) || act != hook.Deny {
		t.Fatalf("full-ops without CapMeta = (%v, %v); want (Deny, ErrCapabilityDenied)", act, err)
	}

	// Fails without CapWrite (set_field_int).
	noWriteOps := newTestEvent(hook.EventSpec{Name: "packet", Capabilities: hook.CapRead | hook.CapMeta}, "tx").
		WithField("dst_port", 80).WithMeta(map[string]any{"tmp": "val"})
	if act, err := fullOpsHook.Run(context.Background(), noWriteOps.Context()); !errors.Is(err, hook.ErrCapabilityDenied) || act != hook.Deny {
		t.Fatalf("full-ops without CapWrite = (%v, %v); want (Deny, ErrCapabilityDenied)", act, err)
	}
}

func TestWasmHookConcurrencyAndFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "check.wasm")
	if err := os.WriteFile(path, buildClientCheckHookWasm(), 0o600); err != nil {
		t.Fatalf("write wasm: %v", err)
	}

	h, err := wasmhook.New(
		wasmhook.WithName("concurrent"),
		wasmhook.WithFile(path),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = h.Close() }()

	var wg sync.WaitGroup
	for g := range 12 {
		id := g
		wg.Go(func() {
			for i := range 40 {
				port := 2000 + id*100 + i
				if i%2 == 1 {
					port = 100
				}
				ev := newTestEvent(hook.EventSpec{Name: "client_accept", Capabilities: hook.CapRead | hook.CapMeta | hook.CapVerdict}, "srv").
					WithField("client_port", port).
					WithField("payload", []byte("ok"))
				act, err := h.Run(context.Background(), ev.Context())
				if err != nil {
					t.Errorf("Run: %v", err)
					return
				}
				want := hook.Allow
				if port < 1024 {
					want = hook.Deny
				}
				if act != want {
					t.Errorf("port=%d: act=%v; want %v", port, act, want)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestWasmHookTimeoutOnInfiniteLoop(t *testing.T) {
	h, err := wasmhook.New(
		wasmhook.WithName("looper"),
		wasmFileOpt(t, buildInfiniteLoopHookWasm()),
		wasmhook.WithTimeout(30*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = h.Close() }()

	act, err := h.Run(context.Background(), newTestEvent(hook.EventSpec{Name: "ev", Capabilities: hook.CapAll}, "m").Context())
	if err == nil || !strings.Contains(err.Error(), "timed out") || act != hook.Deny {
		t.Fatalf("expected timeout error + Deny, got act=%v err=%v", act, err)
	}
}

func TestWasmHookContextCancelWithoutTimeout(t *testing.T) {
	// Even with timeout == 0, cancelling ctx must interrupt an infinite loop.
	h, err := wasmhook.New(
		wasmhook.WithName("looper-cancel"),
		wasmFileOpt(t, buildInfiniteLoopHookWasm()),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = h.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	act, err := h.Run(ctx, newTestEvent(hook.EventSpec{Name: "ev", Capabilities: hook.CapAll}, "m").Context())
	if !errors.Is(err, context.DeadlineExceeded) || act != hook.Deny {
		t.Fatalf("expected context.DeadlineExceeded + Deny, got act=%v err=%v", act, err)
	}
}

func TestWasmHookDiscardsTrappedInstance(t *testing.T) {
	h, err := wasmhook.New(
		wasmhook.WithName("trap-counter"),
		wasmFileOpt(t, buildStatefulTrapHookWasm()),
		wasmhook.WithMaxPoolSize(1),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = h.Close() }()

	spec := hook.EventSpec{Name: "ev", Capabilities: hook.CapAll}

	// Call 1: no trap -> counter becomes 1 (reused instance).
	ev1 := newTestEvent(spec, "m").WithField("trap", 0)
	if act, err := h.Run(context.Background(), ev1.Context()); err != nil || act != hook.Allow {
		t.Fatalf("call 1 = (%v, %v); want (Allow, nil)", act, err)
	}
	if got, _ := ev1.Field("count"); got != int64(1) {
		t.Fatalf("call 1 count = %v; want 1", got)
	}

	// Call 2: no trap -> same pooled instance increments counter to 2.
	ev2 := newTestEvent(spec, "m").WithField("trap", 0)
	if act, err := h.Run(context.Background(), ev2.Context()); err != nil || act != hook.Allow {
		t.Fatalf("call 2 = (%v, %v); want (Allow, nil)", act, err)
	}
	if got, _ := ev2.Field("count"); got != int64(2) {
		t.Fatalf("call 2 count = %v; want 2", got)
	}

	// Call 3: triggers unreachable trap after mutating global state -> must fail and discard instance.
	ev3 := newTestEvent(spec, "m").WithField("trap", 1)
	if act, err := h.Run(context.Background(), ev3.Context()); err == nil || act != hook.Deny {
		t.Fatalf("call 3 trap = (%v, %v); want (Deny, error)", act, err)
	}

	// Call 4: must run on a fresh instance with counter reset back to 1.
	ev4 := newTestEvent(spec, "m").WithField("trap", 0)
	if act, err := h.Run(context.Background(), ev4.Context()); err != nil || act != hook.Allow {
		t.Fatalf("call 4 = (%v, %v); want (Allow, nil)", act, err)
	}
	if got, _ := ev4.Field("count"); got != int64(1) {
		t.Fatalf("call 4 count = %v; want 1 (fresh instance after trap)", got)
	}
}

func TestWasmHookMemoryLimitAndMaxPoolSize(t *testing.T) {
	if _, err := wasmhook.New(
		wasmFileOpt(t, buildConstReturnHookWasm(0)),
		wasmhook.WithMaxPoolSize(0),
	); err == nil {
		t.Fatal("expected error for non-positive max_pool_size")
	}

	// Module declares 2 pages of memory; limit of 1 page must reject it.
	twoPageMod := buildMultiPageMemoryHookWasm(2)
	if _, err := wasmhook.New(
		wasmFileOpt(t, twoPageMod),
		wasmhook.WithMemoryLimitPages(1),
	); err == nil {
		t.Fatal("expected error when module exceeds memory limit pages")
	}

	// With 2 pages allowed, the same module succeeds.
	h, err := wasmhook.New(
		wasmFileOpt(t, twoPageMod),
		wasmhook.WithMemoryLimitPages(2),
		wasmhook.WithMaxPoolSize(2),
	)
	if err != nil {
		t.Fatalf("New with 2 pages allowed: %v", err)
	}
	defer func() { _ = h.Close() }()
	if act, err := h.Run(context.Background(), newTestEvent(hook.EventSpec{Name: "ev", Capabilities: hook.CapAll}, "m").Context()); err != nil || act != hook.Allow {
		t.Fatalf("Run = (%v, %v); want (Allow, nil)", act, err)
	}
}

// buildStatefulTrapHookWasm builds a Wasm module with a mutable i64 global
// counter. On each call it increments the global, writes it via
// set_field_int("count", global), and executes unreachable if
// get_field_int("trap") == 1.
func buildStatefulTrapHookWasm() []byte {
	var mod []byte
	mod = append(mod, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)

	// Types:
	// 0: (i32, i32) -> i64          (get_field_int)
	// 1: (i32, i32, i64) -> i32     (set_field_int)
	// 2: () -> i32                  (hook)
	var typeSec []byte
	typeSec = append(typeSec, 3)
	typeSec = append(typeSec, wasmFuncType([]byte{0x7f, 0x7f}, []byte{0x7e})...)
	typeSec = append(typeSec, wasmFuncType([]byte{0x7f, 0x7f, 0x7e}, []byte{0x7f})...)
	typeSec = append(typeSec, wasmFuncType(nil, []byte{0x7f})...)
	mod = append(mod, wasmSection(1, typeSec)...)

	var impSec []byte
	impSec = append(impSec, 2)
	impSec = append(impSec, wasmStr("darkoob")...)
	impSec = append(impSec, wasmStr("get_field_int")...)
	impSec = append(impSec, 0x00, 0x00)
	impSec = append(impSec, wasmStr("darkoob")...)
	impSec = append(impSec, wasmStr("set_field_int")...)
	impSec = append(impSec, 0x00, 0x01)
	mod = append(mod, wasmSection(2, impSec)...)

	// Defined func 2 -> type 2
	mod = append(mod, wasmSection(3, []byte{1, 2})...)
	// Memory: min=1
	mod = append(mod, wasmSection(5, []byte{1, 0, 1})...)
	// Global 0: mut i64 = 0
	mod = append(mod, wasmSection(6, []byte{1, 0x7e, 0x01, 0x42, 0x00, 0x0b})...)

	var expSec []byte
	expSec = append(expSec, 2)
	expSec = append(expSec, wasmStr("memory")...)
	expSec = append(expSec, 0x02, 0x00)
	expSec = append(expSec, wasmStr("hook")...)
	expSec = append(expSec, 0x00, 0x02)
	mod = append(mod, wasmSection(7, expSec)...)

	// Data: 0="trap"(4), 16="count"(5)
	body := []byte{
		0x00,                   // 0 locals
		0x23, 0x00,             // global.get 0
		0x42, 0x01,             // i64.const 1
		0x7c,                   // i64.add
		0x24, 0x00,             // global.set 0
		0x41, 16, 0x41, 5,      // "count", 5
		0x23, 0x00,             // global.get 0
		0x10, 0x01, 0x1a,       // call set_field_int; drop
		0x41, 0, 0x41, 4,       // "trap", 4
		0x10, 0x00,             // call get_field_int
		0x42, 0x01,             // i64.const 1
		0x51,                   // i64.eq
		0x04, 0x40,             // if
		0x00,                   // unreachable (trap!)
		0x0b,                   // end if
		0x41, 0x00,             // return 0
		0x0b,
	}
	var codeSec []byte
	codeSec = append(codeSec, 1)
	codeSec = append(codeSec, uleb128(uint32(len(body)))...)
	codeSec = append(codeSec, body...)
	mod = append(mod, wasmSection(10, codeSec)...)

	addSeg := func(buf *[]byte, offset int32, s string) {
		*buf = append(*buf, 0x00, 0x41)
		*buf = append(*buf, sleb128(offset)...)
		*buf = append(*buf, 0x0b)
		*buf = append(*buf, wasmStr(s)...)
	}
	var dataSec []byte
	dataSec = append(dataSec, 2)
	addSeg(&dataSec, 0, "trap")
	addSeg(&dataSec, 16, "count")
	mod = append(mod, wasmSection(11, dataSec)...)
	return mod
}

func buildMultiPageMemoryHookWasm(minPages uint32) []byte {
	var mod []byte
	mod = append(mod, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)
	typeSec := append([]byte{1}, wasmFuncType(nil, []byte{0x7f})...)
	mod = append(mod, wasmSection(1, typeSec)...)
	mod = append(mod, wasmSection(3, []byte{1, 0})...)
	memSec := append([]byte{1, 0}, uleb128(minPages)...)
	mod = append(mod, wasmSection(5, memSec)...)

	var expSec []byte
	expSec = append(expSec, 2)
	expSec = append(expSec, wasmStr("memory")...)
	expSec = append(expSec, 0x02, 0x00)
	expSec = append(expSec, wasmStr("hook")...)
	expSec = append(expSec, 0x00, 0x00)
	mod = append(mod, wasmSection(7, expSec)...)

	body := []byte{0x00, 0x41, 0x00, 0x0b}
	codeSec := append([]byte{1}, uleb128(uint32(len(body)))...)
	codeSec = append(codeSec, body...)
	mod = append(mod, wasmSection(10, codeSec)...)
	return mod
}

func TestWasmHookValidationAndClose(t *testing.T) {
	if _, err := wasmhook.New(); err == nil {
		t.Fatal("expected error when file is not set")
	}
	if _, err := wasmhook.New(wasmFileOpt(t, []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})); err == nil {
		t.Fatal("expected error for module missing hook export")
	}

	h, err := wasmhook.New(wasmFileOpt(t, buildConstReturnHookWasm(0)))
	if err != nil {
		t.Fatalf("New const hook: %v", err)
	}
	if _, err := h.Run(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil context")
	}
	evSpec := hook.EventSpec{Name: "ev", Capabilities: hook.CapAll}
	act, err := h.Run(context.Background(), newTestEvent(evSpec, "m").Context())
	if err != nil || act != hook.Allow {
		t.Fatalf("Run const 0 = (%v, %v); want (Allow, nil)", act, err)
	}
	_ = h.Close()
	if _, err := h.Run(context.Background(), newTestEvent(evSpec, "m").Context()); err == nil {
		t.Fatal("expected error after Close")
	}
}

// --- Minimal WebAssembly binary builders for self-contained tests ---

func wasmSection(id byte, payload []byte) []byte {
	var out []byte
	out = append(out, id)
	out = append(out, uleb128(uint32(len(payload)))...)
	out = append(out, payload...)
	return out
}

func uleb128(v uint32) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		out = append(out, b)
		if v == 0 {
			return out
		}
	}
}

func sleb128(v int32) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0) {
			out = append(out, b)
			return out
		}
		out = append(out, b|0x80)
	}
}

func wasmStr(s string) []byte {
	out := uleb128(uint32(len(s)))
	return append(out, s...)
}

func wasmFuncType(params, results []byte) []byte {
	out := []byte{0x60}
	out = append(out, uleb128(uint32(len(params)))...)
	out = append(out, params...)
	out = append(out, uleb128(uint32(len(results)))...)
	out = append(out, results...)
	return out
}

// buildConstReturnHookWasm constructs a pure Wasm module without linear memory
// that exports hook() -> i32 returning val.
func buildConstReturnHookWasm(val int32) []byte {
	var mod []byte
	mod = append(mod, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)

	// Type 0: () -> i32
	typeSec := append([]byte{1}, wasmFuncType(nil, []byte{0x7f})...)
	mod = append(mod, wasmSection(1, typeSec)...)

	// Function 0 -> type 0
	mod = append(mod, wasmSection(3, []byte{1, 0})...)

	// Export "hook" -> func 0
	var expSec []byte
	expSec = append(expSec, 1)
	expSec = append(expSec, wasmStr("hook")...)
	expSec = append(expSec, 0x00, 0x00)
	mod = append(mod, wasmSection(7, expSec)...)

	var body []byte
	body = append(body, 0x00) // 0 locals
	body = append(body, 0x41)
	body = append(body, sleb128(val)...)
	body = append(body, 0x0b)

	var codeSec []byte
	codeSec = append(codeSec, 1)
	codeSec = append(codeSec, uleb128(uint32(len(body)))...)
	codeSec = append(codeSec, body...)
	mod = append(mod, wasmSection(10, codeSec)...)
	return mod
}

// buildClientCheckHookWasm builds a Wasm module that:
//   - imports darkoob.get_field_int(i32, i32) -> i64          [func 0]
//   - imports darkoob.get_field(i32, i32, i32, i32) -> i32    [func 1]
//   - imports darkoob.set_meta(i32, i32, i32, i32) -> i32     [func 2]
//   - exports memory (1 page) with data strings at fixed offsets:
//     0..10:  "client_port" (len 11)
//     16..22: "payload"     (len 7)
//     32..35: "from"        (len 4)
//     40..43: "wasm"        (len 4)
//     256..:  scratch buffer for payload
//   - exports hook() -> i32 [func 3]:
//     1. if get_field_int("client_port") < 1024 -> return -1
//     2. n = get_field("payload", 256, 256); if n > 0 && mem[256] == 'X' -> return -1
//     3. set_meta("from", "wasm")
//     4. return 0
func buildClientCheckHookWasm() []byte {
	var mod []byte
	mod = append(mod, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)

	// Types:
	// 0: (i32, i32) -> i64
	// 1: (i32, i32, i32, i32) -> i32
	// 2: () -> i32
	var typeSec []byte
	typeSec = append(typeSec, 3)
	typeSec = append(typeSec, wasmFuncType([]byte{0x7f, 0x7f}, []byte{0x7e})...)
	typeSec = append(typeSec, wasmFuncType([]byte{0x7f, 0x7f, 0x7f, 0x7f}, []byte{0x7f})...)
	typeSec = append(typeSec, wasmFuncType(nil, []byte{0x7f})...)
	mod = append(mod, wasmSection(1, typeSec)...)

	// Imports:
	var impSec []byte
	impSec = append(impSec, 3)
	addImp := func(name string, typeIdx byte) {
		impSec = append(impSec, wasmStr("darkoob")...)
		impSec = append(impSec, wasmStr(name)...)
		impSec = append(impSec, 0x00, typeIdx)
	}
	addImp("get_field_int", 0) // func 0
	addImp("get_field", 1)     // func 1
	addImp("set_meta", 1)      // func 2
	mod = append(mod, wasmSection(2, impSec)...)

	// Defined func 3 -> type 2
	mod = append(mod, wasmSection(3, []byte{1, 2})...)

	// Memory: min=1
	mod = append(mod, wasmSection(5, []byte{1, 0, 1})...)

	// Exports: memory + hook (func 3)
	var expSec []byte
	expSec = append(expSec, 2)
	expSec = append(expSec, wasmStr("memory")...)
	expSec = append(expSec, 0x02, 0x00)
	expSec = append(expSec, wasmStr("hook")...)
	expSec = append(expSec, 0x00, 0x03)
	mod = append(mod, wasmSection(7, expSec)...)

	// Code for hook() -> i32:
	// local 0: i32 (n)
	var body []byte
	body = append(body, 0x01, 0x01, 0x7f) // 1 local i32

	// if get_field_int(0, 11) < 1024 -> return -1
	body = append(body,
		0x41, 0x00, // i32.const 0 ("client_port")
		0x41, 11, // i32.const 11
		0x10, 0x00, // call get_field_int
		0x42, // i64.const 1024
	)
	body = append(body, sleb128(1024)...)
	body = append(body,
		0x53,       // i64.lt_s
		0x04, 0x40, // if
		0x41, 0x7f, // i32.const -1
		0x0f, // return
		0x0b, // end if
	)

	// local.0 = get_field(16, 7, 256, 256)
	body = append(body, 0x41, 16, 0x41, 7)
	body = append(body, 0x41)
	body = append(body, sleb128(256)...)
	body = append(body, 0x41)
	body = append(body, sleb128(256)...)
	body = append(body,
		0x10, 0x01, // call get_field
		0x21, 0x00, // local.set 0
	)

	// if local.0 > 0 && mem[256] == 'X' (0x58) -> return -1
	body = append(body,
		0x20, 0x00, // local.get 0
		0x41, 0x00, // i32.const 0
		0x4a,       // i32.gt_s
		0x04, 0x40, // if
		0x41, // i32.const 256
	)
	body = append(body, sleb128(256)...)
	body = append(body,
		0x2d, 0x00, 0x00, // i32.load8_u
		0x41, // i32.const 'X'
	)
	body = append(body, sleb128('X')...)
	body = append(body,
		0x46,       // i32.eq
		0x04, 0x40, // if
		0x41, 0x7f, // i32.const -1
		0x0f, // return
		0x0b, // end if
		0x0b, // end if
	)

	// set_meta(32, 4, 40, 4) -> drop
	body = append(body,
		0x41, 32,
		0x41, 4,
		0x41, 40,
		0x41, 4,
		0x10, 0x02, // call set_meta
		0x1a, // drop
	)

	// return 0
	body = append(body, 0x41, 0x00, 0x0b)

	var codeSec []byte
	codeSec = append(codeSec, 1)
	codeSec = append(codeSec, uleb128(uint32(len(body)))...)
	codeSec = append(codeSec, body...)
	mod = append(mod, wasmSection(10, codeSec)...)

	// Data section: 4 segments
	addSeg := func(buf *[]byte, offset int32, s string) {
		*buf = append(*buf, 0x00, 0x41)
		*buf = append(*buf, sleb128(offset)...)
		*buf = append(*buf, 0x0b)
		*buf = append(*buf, wasmStr(s)...)
	}
	var dataSec []byte
	dataSec = append(dataSec, 4)
	addSeg(&dataSec, 0, "client_port")
	addSeg(&dataSec, 16, "payload")
	addSeg(&dataSec, 32, "from")
	addSeg(&dataSec, 40, "wasm")
	mod = append(mod, wasmSection(11, dataSec)...)

	return mod
}

// buildJSONCopyHookWasm reads event, module, and context JSON via host imports
// and writes them into meta keys "event", "module", and "json".
func buildJSONCopyHookWasm() []byte {
	var mod []byte
	mod = append(mod, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)

	// Types:
	// 0: (i32, i32) -> i32
	// 1: (i32, i32, i32, i32) -> i32
	// 2: () -> i32
	var typeSec []byte
	typeSec = append(typeSec, 3)
	typeSec = append(typeSec, wasmFuncType([]byte{0x7f, 0x7f}, []byte{0x7f})...)
	typeSec = append(typeSec, wasmFuncType([]byte{0x7f, 0x7f, 0x7f, 0x7f}, []byte{0x7f})...)
	typeSec = append(typeSec, wasmFuncType(nil, []byte{0x7f})...)
	mod = append(mod, wasmSection(1, typeSec)...)

	var impSec []byte
	impSec = append(impSec, 4)
	addImp := func(name string, typeIdx byte) {
		impSec = append(impSec, wasmStr("darkoob")...)
		impSec = append(impSec, wasmStr(name)...)
		impSec = append(impSec, 0x00, typeIdx)
	}
	addImp("get_event", 0)        // func 0
	addImp("get_module", 0)       // func 1
	addImp("get_context_json", 0) // func 2
	addImp("set_meta", 1)         // func 3
	mod = append(mod, wasmSection(2, impSec)...)

	mod = append(mod, wasmSection(3, []byte{1, 2})...)
	mod = append(mod, wasmSection(5, []byte{1, 0, 1})...)

	var expSec []byte
	expSec = append(expSec, 2)
	expSec = append(expSec, wasmStr("memory")...)
	expSec = append(expSec, 0x02, 0x00)
	expSec = append(expSec, wasmStr("hook")...)
	expSec = append(expSec, 0x00, 0x04)
	mod = append(mod, wasmSection(7, expSec)...)

	// Data offsets:
	// 0:  "event"  (len 5)
	// 16: "module" (len 6)
	// 32: "json"   (len 4)
	// 256: scratch buffer (cap 1024)
	var body []byte
	body = append(body, 0x01, 0x01, 0x7f) // local 0: i32 (len)

	emitCopy := func(getterIdx byte, keyOff, keyLen int32) {
		body = append(body, 0x41)
		body = append(body, sleb128(256)...)
		body = append(body, 0x41)
		body = append(body, sleb128(1024)...)
		body = append(body, 0x10, getterIdx, 0x21, 0x00) // local.0 = getter(256, 1024)

		body = append(body, 0x41)
		body = append(body, sleb128(keyOff)...)
		body = append(body, 0x41)
		body = append(body, sleb128(keyLen)...)
		body = append(body, 0x41)
		body = append(body, sleb128(256)...)
		body = append(body, 0x20, 0x00)       // local.0
		body = append(body, 0x10, 0x03, 0x1a) // set_meta(...); drop
	}
	emitCopy(0, 0, 5)  // event
	emitCopy(1, 16, 6) // module
	emitCopy(2, 32, 4) // json
	body = append(body, 0x41, 0x00, 0x0b)

	var codeSec []byte
	codeSec = append(codeSec, 1)
	codeSec = append(codeSec, uleb128(uint32(len(body)))...)
	codeSec = append(codeSec, body...)
	mod = append(mod, wasmSection(10, codeSec)...)

	addSeg := func(buf *[]byte, offset int32, s string) {
		*buf = append(*buf, 0x00, 0x41)
		*buf = append(*buf, sleb128(offset)...)
		*buf = append(*buf, 0x0b)
		*buf = append(*buf, wasmStr(s)...)
	}
	var dataSec []byte
	dataSec = append(dataSec, 3)
	addSeg(&dataSec, 0, "event")
	addSeg(&dataSec, 16, "module")
	addSeg(&dataSec, 32, "json")
	mod = append(mod, wasmSection(11, dataSec)...)

	return mod
}

func buildInfiniteLoopHookWasm() []byte {
	var mod []byte
	mod = append(mod, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)
	typeSec := append([]byte{1}, wasmFuncType(nil, []byte{0x7f})...)
	mod = append(mod, wasmSection(1, typeSec)...)
	mod = append(mod, wasmSection(3, []byte{1, 0})...)

	var expSec []byte
	expSec = append(expSec, 1)
	expSec = append(expSec, wasmStr("hook")...)
	expSec = append(expSec, 0x00, 0x00)
	mod = append(mod, wasmSection(7, expSec)...)

	body := []byte{
		0x00,       // 0 locals
		0x03, 0x40, // loop
		0x0c, 0x00, // br 0
		0x0b,       // end loop
		0x41, 0x00, // i32.const 0
		0x0b, // end
	}
	var codeSec []byte
	codeSec = append(codeSec, 1)
	codeSec = append(codeSec, uleb128(uint32(len(body)))...)
	codeSec = append(codeSec, body...)
	mod = append(mod, wasmSection(10, codeSec)...)
	return mod
}

// buildSetFieldHookWasm builds a Wasm module that calls
// darkoob.set_field("payload", "new"), drops its return value, and returns 0.
func buildSetFieldHookWasm() []byte {
	var mod []byte
	mod = append(mod, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)

	var typeSec []byte
	typeSec = append(typeSec, 2)
	typeSec = append(typeSec, wasmFuncType([]byte{0x7f, 0x7f, 0x7f, 0x7f}, []byte{0x7f})...)
	typeSec = append(typeSec, wasmFuncType(nil, []byte{0x7f})...)
	mod = append(mod, wasmSection(1, typeSec)...)

	var impSec []byte
	impSec = append(impSec, 1)
	impSec = append(impSec, wasmStr("darkoob")...)
	impSec = append(impSec, wasmStr("set_field")...)
	impSec = append(impSec, 0x00, 0x00)
	mod = append(mod, wasmSection(2, impSec)...)

	mod = append(mod, wasmSection(3, []byte{1, 1})...)
	mod = append(mod, wasmSection(5, []byte{1, 0, 1})...)

	var expSec []byte
	expSec = append(expSec, 2)
	expSec = append(expSec, wasmStr("memory")...)
	expSec = append(expSec, 0x02, 0x00)
	expSec = append(expSec, wasmStr("hook")...)
	expSec = append(expSec, 0x00, 0x01)
	mod = append(mod, wasmSection(7, expSec)...)

	// Data: 0="payload"(7), 16="new"(3)
	body := []byte{
		0x00,                                           // 0 locals
		0x41, 0, 0x41, 7, 0x41, 16, 0x41, 3, 0x10, 0x00, // call set_field("payload", "new")
		0x1a,       // drop
		0x41, 0x00, // return 0
		0x0b,
	}
	var codeSec []byte
	codeSec = append(codeSec, 1)
	codeSec = append(codeSec, uleb128(uint32(len(body)))...)
	codeSec = append(codeSec, body...)
	mod = append(mod, wasmSection(10, codeSec)...)

	addSeg := func(buf *[]byte, offset int32, s string) {
		*buf = append(*buf, 0x00, 0x41)
		*buf = append(*buf, sleb128(offset)...)
		*buf = append(*buf, 0x0b)
		*buf = append(*buf, wasmStr(s)...)
	}
	var dataSec []byte
	dataSec = append(dataSec, 2)
	addSeg(&dataSec, 0, "payload")
	addSeg(&dataSec, 16, "new")
	mod = append(mod, wasmSection(11, dataSec)...)
	return mod
}

// buildHasCapHookWasm builds a Wasm module that calls
// darkoob.has_cap("write") and returns 0 if granted (1) else -1.
func buildHasCapHookWasm() []byte {
	var mod []byte
	mod = append(mod, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)

	var typeSec []byte
	typeSec = append(typeSec, 2)
	typeSec = append(typeSec, wasmFuncType([]byte{0x7f, 0x7f}, []byte{0x7f})...)
	typeSec = append(typeSec, wasmFuncType(nil, []byte{0x7f})...)
	mod = append(mod, wasmSection(1, typeSec)...)

	var impSec []byte
	impSec = append(impSec, 1)
	impSec = append(impSec, wasmStr("darkoob")...)
	impSec = append(impSec, wasmStr("has_cap")...)
	impSec = append(impSec, 0x00, 0x00)
	mod = append(mod, wasmSection(2, impSec)...)

	mod = append(mod, wasmSection(3, []byte{1, 1})...)
	mod = append(mod, wasmSection(5, []byte{1, 0, 1})...)

	var expSec []byte
	expSec = append(expSec, 2)
	expSec = append(expSec, wasmStr("memory")...)
	expSec = append(expSec, 0x02, 0x00)
	expSec = append(expSec, wasmStr("hook")...)
	expSec = append(expSec, 0x00, 0x01)
	mod = append(mod, wasmSection(7, expSec)...)

	// Data: 0="write"(5)
	// return has_cap("write") - 1  (1 -> 0 Allow, 0 -> -1 Deny)
	body := []byte{
		0x00,
		0x41, 0, 0x41, 5, 0x10, 0x00,
		0x41, 1, 0x6b, // i32.sub
		0x0b,
	}
	var codeSec []byte
	codeSec = append(codeSec, 1)
	codeSec = append(codeSec, uleb128(uint32(len(body)))...)
	codeSec = append(codeSec, body...)
	mod = append(mod, wasmSection(10, codeSec)...)

	var dataSec []byte
	dataSec = append(dataSec, 1, 0x00, 0x41, 0x00, 0x0b)
	dataSec = append(dataSec, wasmStr("write")...)
	mod = append(mod, wasmSection(11, dataSec)...)
	return mod
}

// buildMetaAndFieldIntOpsHookWasm exercises has_field, get_meta, del_meta,
// set_field_int, and log in a single guest call.
func buildMetaAndFieldIntOpsHookWasm() []byte {
	var mod []byte
	mod = append(mod, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)

	// Types:
	// 0: (i32, i32) -> i32             (has_field, del_meta)
	// 1: (i32, i32, i32, i32) -> i32   (get_meta)
	// 2: (i32, i32, i64) -> i32        (set_field_int)
	// 3: (i32, i32) -> ()              (log)
	// 4: () -> i32                     (hook)
	var typeSec []byte
	typeSec = append(typeSec, 5)
	typeSec = append(typeSec, wasmFuncType([]byte{0x7f, 0x7f}, []byte{0x7f})...)
	typeSec = append(typeSec, wasmFuncType([]byte{0x7f, 0x7f, 0x7f, 0x7f}, []byte{0x7f})...)
	typeSec = append(typeSec, wasmFuncType([]byte{0x7f, 0x7f, 0x7e}, []byte{0x7f})...)
	typeSec = append(typeSec, wasmFuncType([]byte{0x7f, 0x7f}, nil)...)
	typeSec = append(typeSec, wasmFuncType(nil, []byte{0x7f})...)
	mod = append(mod, wasmSection(1, typeSec)...)

	var impSec []byte
	impSec = append(impSec, 5)
	addImp := func(name string, typeIdx byte) {
		impSec = append(impSec, wasmStr("darkoob")...)
		impSec = append(impSec, wasmStr(name)...)
		impSec = append(impSec, 0x00, typeIdx)
	}
	addImp("has_field", 0)     // func 0
	addImp("get_meta", 1)      // func 1
	addImp("del_meta", 0)      // func 2
	addImp("set_field_int", 2) // func 3
	addImp("log", 3)           // func 4
	mod = append(mod, wasmSection(2, impSec)...)

	mod = append(mod, wasmSection(3, []byte{1, 4})...) // func 5 -> type 4
	mod = append(mod, wasmSection(5, []byte{1, 0, 1})...)

	var expSec []byte
	expSec = append(expSec, 2)
	expSec = append(expSec, wasmStr("memory")...)
	expSec = append(expSec, 0x02, 0x00)
	expSec = append(expSec, wasmStr("hook")...)
	expSec = append(expSec, 0x00, 0x05)
	mod = append(mod, wasmSection(7, expSec)...)

	// Data: 0="dst_port"(8), 16="tmp"(3), 32="ok"(2), 256=scratch
	var body []byte
	body = append(body, 0x00) // 0 locals
	// has_field("dst_port"); drop
	body = append(body, 0x41, 0, 0x41, 8, 0x10, 0x00, 0x1a)
	// get_meta("tmp", 256, 64); drop
	body = append(body, 0x41, 16, 0x41, 3, 0x41)
	body = append(body, sleb128(256)...)
	body = append(body, 0x41)
	body = append(body, sleb128(64)...)
	body = append(body, 0x10, 0x01, 0x1a)
	// del_meta("tmp"); drop
	body = append(body, 0x41, 16, 0x41, 3, 0x10, 0x02, 0x1a)
	// set_field_int("dst_port", 8080); drop
	body = append(body, 0x41, 0, 0x41, 8, 0x42)
	body = append(body, sleb128(8080)...)
	body = append(body, 0x10, 0x03, 0x1a)
	// log("ok")
	body = append(body, 0x41, 32, 0x41, 2, 0x10, 0x04)
	// return 0
	body = append(body, 0x41, 0x00, 0x0b)

	var codeSec []byte
	codeSec = append(codeSec, 1)
	codeSec = append(codeSec, uleb128(uint32(len(body)))...)
	codeSec = append(codeSec, body...)
	mod = append(mod, wasmSection(10, codeSec)...)

	addSeg := func(buf *[]byte, offset int32, s string) {
		*buf = append(*buf, 0x00, 0x41)
		*buf = append(*buf, sleb128(offset)...)
		*buf = append(*buf, 0x0b)
		*buf = append(*buf, wasmStr(s)...)
	}
	var dataSec []byte
	dataSec = append(dataSec, 3)
	addSeg(&dataSec, 0, "dst_port")
	addSeg(&dataSec, 16, "tmp")
	addSeg(&dataSec, 32, "ok")
	mod = append(mod, wasmSection(11, dataSec)...)
	return mod
}
