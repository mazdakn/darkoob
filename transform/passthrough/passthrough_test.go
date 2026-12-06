package passthrough_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/mazdakn/darkoob/hook"
	starlarkhook "github.com/mazdakn/darkoob/hook/starlark"
	wasmhook "github.com/mazdakn/darkoob/hook/wasm"
	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	"github.com/mazdakn/darkoob/transform/passthrough"
)

func TestPassthroughNoHooks(t *testing.T) {
	tx, err := passthrough.New(passthrough.WithName("wire"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = tx.Close() }()

	if tx.Name() != "wire" {
		t.Fatalf("Name() = %q; want wire", tx.Name())
	}
	if got := tx.SupportedHooks(); !slices.Equal(got, []string{passthrough.EventPacket}) {
		t.Fatalf("SupportedHooks() = %v; want [packet]", got)
	}
	if specs := tx.HookSpecs(); len(specs) != 1 || specs[0].Name != passthrough.EventPacket || specs[0].Capabilities != hook.CapAll {
		t.Fatalf("HookSpecs() = %+v; want PacketSpec", specs)
	}

	pkt, _ := packet.New(
		packet.WithSrcAddrPort("10.0.0.1:1000"),
		packet.WithDstAddrPort("10.0.0.2:2000"),
		packet.WithProto(proto.UDP),
		packet.WithPayload([]byte("unchanged")),
		packet.WithSize(9),
	)
	out, act, err := tx.Process(context.Background(), pkt)
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if act != module.Continue || out != pkt || string(out.Payload) != "unchanged" {
		t.Fatalf("got (%v, %v, %q); want unchanged Continue", out, act, out.Payload)
	}
}

func TestPassthroughStarlarkAndWasmHooksTogether(t *testing.T) {
	starHook, err := starlarkhook.New(
		starlarkhook.WithName("star-pkt"),
		starlarkhook.WithCode(`
def hook(ctx):
    if ctx.event != "packet" or ctx.module != "bridge":
        return DENY
    if ctx.payload.startswith("DROP"):
        return DENY
    tag = ctx.get_meta("in_tag", "none")
    ctx.payload = tag + ":" + ctx.payload
    src, dst = ctx.src, ctx.dst
    ctx.src = dst
    ctx.dst = src
    ctx.set_meta("star", "ok")
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("starlarkhook.New: %v", err)
	}

	// Wasm hook denies if payload starts with '!', otherwise sets dst_port=9090,
	// uppercases payload bytes via XOR 0x20 on lowercase ASCII? Let's keep it clean:
	// denies if payload[0] == '!', else appends "!" to payload, sets dst_port=9090,
	// and sets meta "wasm"="ok".
	wasmHook, err := wasmhook.New(
		wasmhook.WithName("wasm-pkt"),
		wasmhook.WithBytes(buildMutatePacketWasmHook()),
	)
	if err != nil {
		t.Fatalf("wasmhook.New: %v", err)
	}

	tx, err := passthrough.New(
		passthrough.WithName("bridge"),
		passthrough.WithOnPacket(starHook),
		passthrough.WithHook(passthrough.EventPacket, wasmHook),
	)
	if err != nil {
		_ = wasmHook.Close()
		t.Fatalf("passthrough.New: %v", err)
	}
	defer func() { _ = tx.Close() }()

	// Allowed packet passes through Starlark then Wasm hook.
	pkt, _ := packet.New(
		packet.WithSrcAddrPort("10.0.0.1:1111"),
		packet.WithDstAddrPort("10.0.0.2:2222"),
		packet.WithProto(proto.UDP),
		packet.WithPayload([]byte("hello")),
		packet.WithSize(5),
	)
	pkt.SetMeta("in_tag", "vip")

	out, act, err := tx.Process(context.Background(), pkt)
	if err != nil {
		t.Fatalf("Process allowed: %v", err)
	}
	if act != module.Continue {
		t.Fatalf("act = %v; want Continue", act)
	}
	if string(out.Payload) != "vip:hello!" || out.Size != 10 {
		t.Errorf("Payload=%q Size=%d; want vip:hello!, 10", out.Payload, out.Size)
	}
	if out.Src.String() != "10.0.0.2:2222" {
		t.Errorf("Src = %s; want 10.0.0.2:2222", out.Src)
	}
	if out.Dst.String() != "10.0.0.1:9090" {
		t.Errorf("Dst = %s; want 10.0.0.1:9090", out.Dst)
	}
	if v, _ := out.GetMeta("star"); v != "ok" {
		t.Errorf("meta[star] = %v; want ok", v)
	}
	if v, _ := out.GetMeta("wasm"); v != "ok" {
		t.Errorf("meta[wasm] = %v; want ok", v)
	}

	// Dropped by Starlark hook.
	drop1, _ := packet.New(packet.WithPayload([]byte("DROP-me")))
	out, act, err = tx.Process(context.Background(), drop1)
	if err != nil || act != module.Drop || out != nil {
		t.Fatalf("Starlark drop = (%v, %v, %v); want (nil, Drop, nil)", out, act, err)
	}

	// Dropped by Wasm hook (in_tag starts with '!').
	drop2, _ := packet.New(
		packet.WithSrcAddrPort("10.0.0.1:1111"),
		packet.WithDstAddrPort("10.0.0.2:2222"),
		packet.WithPayload([]byte("hi")),
	)
	drop2.SetMeta("in_tag", "!ban")
	out, act, err = tx.Process(context.Background(), drop2)
	if err != nil || act != module.Drop || out != nil {
		t.Fatalf("Wasm drop = (%v, %v, %v); want (nil, Drop, nil)", out, act, err)
	}
}

func TestPassthroughValidationAndConcurrency(t *testing.T) {
	if _, err := passthrough.New(passthrough.WithName("")); err == nil {
		t.Fatal("expected error for empty name")
	}
	if _, err := passthrough.New(passthrough.WithHook("unknown", hook.NewFunc("h", nil))); err == nil {
		t.Fatal("expected error for unsupported event")
	}

	sh, err := starlarkhook.New(
		starlarkhook.WithCode(`
def hook(ctx):
    ctx.payload = "ok:" + ctx.payload
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("starlarkhook.New: %v", err)
	}
	tx, err := passthrough.New(passthrough.WithOnPacket(sh))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = tx.Close() }()

	if _, _, err := tx.Process(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil packet")
	}

	var wg sync.WaitGroup
	for g := range 8 {
		id := g
		wg.Go(func() {
			for i := range 30 {
				raw := fmt.Sprintf("m-%d-%d", id, i)
				pkt, _ := packet.New(packet.WithPayload([]byte(raw)))
				out, act, err := tx.Process(context.Background(), pkt)
				if err != nil || act != module.Continue || string(out.Payload) != "ok:"+raw {
					t.Errorf("got (%v, %v, %v)", out, act, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestPassthroughUnknownFieldAndEmptyEndpoints(t *testing.T) {
	// Unknown field write must fail loudly rather than being silently ignored.
	badHook, err := starlarkhook.New(
		starlarkhook.WithCode(`
def hook(ctx):
    ctx.paylaod = "typo"
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("starlarkhook.New: %v", err)
	}
	txBad, err := passthrough.New(passthrough.WithOnPacket(badHook))
	if err != nil {
		t.Fatalf("passthrough.New: %v", err)
	}
	defer func() { _ = txBad.Close() }()

	pkt, _ := packet.New(packet.WithPayload([]byte("hi")))
	if _, act, err := txBad.Process(context.Background(), pkt); !errors.Is(err, hook.ErrCapabilityDenied) || act != module.Drop {
		t.Fatalf("unknown field = (%v, %v); want (Drop, ErrCapabilityDenied)", act, err)
	}

	// Clearing or swapping empty src/dst endpoints must succeed.
	swapHook, err := starlarkhook.New(
		starlarkhook.WithCode(`
def hook(ctx):
    src, dst = ctx.src, ctx.dst
    ctx.src = dst
    ctx.dst = src
    return ALLOW
`),
	)
	if err != nil {
		t.Fatalf("starlarkhook.New swap: %v", err)
	}
	txSwap, err := passthrough.New(passthrough.WithOnPacket(swapHook))
	if err != nil {
		t.Fatalf("passthrough.New swap: %v", err)
	}
	defer func() { _ = txSwap.Close() }()

	oneSided, _ := packet.New(packet.WithSrcAddrPort("10.0.0.1:1234"))
	out, act, err := txSwap.Process(context.Background(), oneSided)
	if err != nil || act != module.Continue {
		t.Fatalf("swap with empty dst = (%v, %v); want (Continue, nil)", act, err)
	}
	if out.Src.IsValid() {
		t.Errorf("out.Src = %v; want invalid (empty)", out.Src)
	}
	if out.Dst.String() != "10.0.0.1:1234" {
		t.Errorf("out.Dst = %v; want 10.0.0.1:1234", out.Dst)
	}
}

// buildMutatePacketWasmHook builds a Wasm hook that:
//   - reads field "payload" into mem[256..512]
//   - if n > 0 && mem[256] == '!' -> return -1 (Deny)
//   - appends '!' to mem[256+n] and calls set_field("payload", 256, n+1)
//   - calls set_field_int("dst_port", 9090)
//   - calls set_meta("wasm", "ok")
//   - returns 0 (Allow)
func buildMutatePacketWasmHook() []byte {
	uleb := func(v uint32) []byte {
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
	sleb := func(v int32) []byte {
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
	sec := func(id byte, payload []byte) []byte {
		out := append([]byte{id}, uleb(uint32(len(payload)))...)
		return append(out, payload...)
	}
	wstr := func(s string) []byte {
		return append(uleb(uint32(len(s))), s...)
	}

	var mod []byte
	mod = append(mod, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)

	// Types:
	// 0: (i32, i32, i32, i32) -> i32
	// 1: (i32, i32, i64) -> i32
	// 2: () -> i32
	typeSec := []byte{
		3,
		0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
		0x60, 3, 0x7f, 0x7f, 0x7e, 1, 0x7f,
		0x60, 0, 1, 0x7f,
	}
	mod = append(mod, sec(1, typeSec)...)

	// Imports:
	// func 0: darkoob.get_field (type 0)
	// func 1: darkoob.set_field (type 0)
	// func 2: darkoob.set_field_int (type 1)
	// func 3: darkoob.set_meta (type 0)
	var impSec []byte
	impSec = append(impSec, 4)
	addImp := func(name string, typeIdx byte) {
		impSec = append(impSec, wstr("darkoob")...)
		impSec = append(impSec, wstr(name)...)
		impSec = append(impSec, 0x00, typeIdx)
	}
	addImp("get_field", 0)
	addImp("set_field", 0)
	addImp("set_field_int", 1)
	addImp("set_meta", 0)
	mod = append(mod, sec(2, impSec)...)

	// Defined func 4 -> type 2
	mod = append(mod, sec(3, []byte{1, 2})...)
	// Memory min=1
	mod = append(mod, sec(5, []byte{1, 0, 1})...)

	// Exports: memory + hook (func 4)
	var expSec []byte
	expSec = append(expSec, 2)
	expSec = append(expSec, wstr("memory")...)
	expSec = append(expSec, 0x02, 0x00)
	expSec = append(expSec, wstr("hook")...)
	expSec = append(expSec, 0x00, 0x04)
	mod = append(mod, sec(7, expSec)...)

	// Data offsets:
	// 0:  "payload"  (7)
	// 16: "dst_port" (8)
	// 32: "wasm"     (4)
	// 40: "ok"       (2)
	// 256: scratch buffer
	var body []byte
	body = append(body, 0x01, 0x01, 0x7f) // local 0 = n

	// n = get_field("payload", 256, 256)
	body = append(body, 0x41, 0, 0x41, 7, 0x41)
	body = append(body, sleb(256)...)
	body = append(body, 0x41)
	body = append(body, sleb(256)...)
	body = append(body, 0x10, 0x00, 0x21, 0x00)

	// if n > 0 && mem[256] == '!' -> return -1
	body = append(body, 0x20, 0x00, 0x41, 0x00, 0x4a, 0x04, 0x40)
	body = append(body, 0x41)
	body = append(body, sleb(256)...)
	body = append(body, 0x2d, 0x00, 0x00, 0x41)
	body = append(body, sleb('!')...)
	body = append(body, 0x46, 0x04, 0x40, 0x41, 0x7f, 0x0f, 0x0b, 0x0b)

	// mem[256 + n] = '!'
	body = append(body, 0x41)
	body = append(body, sleb(256)...)
	body = append(body, 0x20, 0x00, 0x6a) // 256 + n
	body = append(body, 0x41)
	body = append(body, sleb('!')...)
	body = append(body, 0x3a, 0x00, 0x00) // store8

	// set_field("payload", 256, n + 1)
	body = append(body, 0x41, 0, 0x41, 7, 0x41)
	body = append(body, sleb(256)...)
	body = append(body, 0x20, 0x00, 0x41, 1, 0x6a) // n + 1
	body = append(body, 0x10, 0x01, 0x1a)          // call set_field; drop

	// set_field_int("dst_port", 9090)
	body = append(body, 0x41, 16, 0x41, 8, 0x42)
	body = append(body, sleb(9090)...)
	body = append(body, 0x10, 0x02, 0x1a) // call set_field_int; drop

	// set_meta("wasm", "ok")
	body = append(body, 0x41, 32, 0x41, 4, 0x41, 40, 0x41, 2, 0x10, 0x03, 0x1a)
	body = append(body, 0x41, 0x00, 0x0b)

	codeSec := append([]byte{1}, uleb(uint32(len(body)))...)
	codeSec = append(codeSec, body...)
	mod = append(mod, sec(10, codeSec)...)

	var dataSec []byte
	dataSec = append(dataSec, 4)
	for _, seg := range []struct {
		off int32
		s   string
	}{
		{0, "payload"},
		{16, "dst_port"},
		{32, "wasm"},
		{40, "ok"},
	} {
		dataSec = append(dataSec, 0x00, 0x41)
		dataSec = append(dataSec, sleb(seg.off)...)
		dataSec = append(dataSec, 0x0b)
		dataSec = append(dataSec, wstr(seg.s)...)
	}
	mod = append(mod, sec(11, dataSec)...)
	return mod
}
