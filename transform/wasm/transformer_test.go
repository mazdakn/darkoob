package wasm_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/darkoob/module"
	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
	wasmtx "github.com/mazdakn/darkoob/transform/wasm"
)

func TestTransformerMutateAndDrop(t *testing.T) {
	tx, err := wasmtx.New(
		wasmtx.WithName("xor-filter"),
		wasmtx.WithBytes(buildXORAndDropWasm()),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = tx.Close() }()

	if tx.Name() != "xor-filter" {
		t.Fatalf("Name() = %q; want xor-filter", tx.Name())
	}

	// Allowed packet: every byte XOR'd with 0x20 (toggles ASCII case).
	pkt, _ := packet.New(
		packet.WithProto(proto.UDP),
		packet.WithPayload([]byte("hello")),
		packet.WithSize(5),
	)
	out, act, err := tx.Process(context.Background(), pkt)
	if err != nil {
		t.Fatalf("Process allowed: %v", err)
	}
	if act != module.Continue || string(out.Payload) != "HELLO" || out.Size != 5 {
		t.Fatalf("got (%v, %q, size=%d); want (Continue, HELLO, 5)", act, out.Payload, out.Size)
	}

	// Dropped packet: starts with 'X' (0x58).
	dropPkt, _ := packet.New(packet.WithPayload([]byte("X-drop")))
	out, act, err = tx.Process(context.Background(), dropPkt)
	if err != nil {
		t.Fatalf("Process drop: %v", err)
	}
	if act != module.Drop || out != nil {
		t.Fatalf("got (%v, %v); want (nil, Drop)", out, act)
	}
}

func TestTransformerHostFunctionsAndAllocator(t *testing.T) {
	tx, err := wasmtx.New(
		wasmtx.WithName("host-test"),
		wasmtx.WithBytes(buildHostAndAllocWasm()),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = tx.Close() }()

	pkt, _ := packet.New(
		packet.WithSrcAddrPort("10.0.0.1:1111"),
		packet.WithDstAddrPort("10.0.0.2:2222"),
		packet.WithProto(proto.UDP),
		packet.WithPayload([]byte("ping")),
		packet.WithSize(4),
	)

	out, act, err := tx.Process(context.Background(), pkt)
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if act != module.Continue {
		t.Fatalf("action = %v; want Continue", act)
	}
	// Guest calls swap_endpoints(), sets dst_port=7777, sets meta "from"="wasm",
	// and appends '!' to the payload in the allocated scratch buffer.
	if out.Src.String() != "10.0.0.2:2222" {
		t.Errorf("Src = %s; want 10.0.0.2:2222", out.Src)
	}
	if out.Dst.String() != "10.0.0.1:7777" {
		t.Errorf("Dst = %s; want 10.0.0.1:7777", out.Dst)
	}
	if string(out.Payload) != "ping!" || out.Size != 5 {
		t.Errorf("Payload=%q Size=%d; want ping!, 5", out.Payload, out.Size)
	}
	if v, ok := out.GetMeta("from"); !ok || v != "wasm" {
		t.Errorf("meta[from] = (%v, %v); want wasm", v, ok)
	}
}

func TestTransformerConcurrencyRace(t *testing.T) {
	dir := t.TempDir()
	wasmPath := filepath.Join(dir, "xor.wasm")
	if err := os.WriteFile(wasmPath, buildXORAndDropWasm(), 0o600); err != nil {
		t.Fatalf("write wasm: %v", err)
	}

	tx, err := wasmtx.New(
		wasmtx.WithName("concurrent"),
		wasmtx.WithFile(wasmPath),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = tx.Close() }()

	var wg sync.WaitGroup
	for g := range 16 {
		id := g
		wg.Go(func() {
			for i := range 50 {
				raw := fmt.Sprintf("abc%02d", (id+i)%26)
				pkt, _ := packet.New(packet.WithPayload([]byte(raw)))
				out, act, err := tx.Process(context.Background(), pkt)
				if err != nil {
					t.Errorf("Process: %v", err)
					return
				}
				if act != module.Continue {
					t.Errorf("expected Continue, got %v", act)
					return
				}
				want := xorBytes([]byte(raw), 0x20)
				if string(out.Payload) != string(want) {
					t.Errorf("payload = %q; want %q", out.Payload, want)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestTransformerTimeoutOnInfiniteLoop(t *testing.T) {
	tx, err := wasmtx.New(
		wasmtx.WithName("looper"),
		wasmtx.WithBytes(buildInfiniteLoopWasm()),
		wasmtx.WithTimeout(30*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = tx.Close() }()

	pkt, _ := packet.New(packet.WithPayload([]byte("hi")))
	_, act, err := tx.Process(context.Background(), pkt)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout error, got err=%v act=%v", err, act)
	}
}

func TestTransformerValidationErrors(t *testing.T) {
	if _, err := wasmtx.New(); err == nil {
		t.Fatal("expected error when neither bytes nor file is set")
	}
	if _, err := wasmtx.New(wasmtx.WithBytes([]byte{0x00}), wasmtx.WithFile("a.wasm")); err == nil {
		t.Fatal("expected error when both bytes and file are set")
	}
	if _, err := wasmtx.New(wasmtx.WithBytes([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})); err == nil {
		t.Fatal("expected error for empty module missing memory/process")
	}

	tx, err := wasmtx.New(wasmtx.WithBytes(buildXORAndDropWasm()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, _, err := tx.Process(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil packet")
	}
	_ = tx.Close()
	pkt, _ := packet.New(packet.WithPayload([]byte("hi")))
	if _, _, err := tx.Process(context.Background(), pkt); err == nil {
		t.Fatal("expected error after Close")
	}
}

func BenchmarkWasmProcess(b *testing.B) {
	tx, err := wasmtx.New(wasmtx.WithBytes(buildXORAndDropWasm()))
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	defer func() { _ = tx.Close() }()

	ctx := context.Background()
	payload := []byte("hello darkoob wasm benchmark payload")

	b.ResetTimer()
	for range b.N {
		pkt := &packet.Packet{Payload: payload, Size: uint32(len(payload))}
		if _, _, err := tx.Process(ctx, pkt); err != nil {
			b.Fatalf("Process: %v", err)
		}
	}
}

func xorBytes(in []byte, mask byte) []byte {
	out := make([]byte, len(in))
	for i, b := range in {
		out[i] = b ^ mask
	}
	return out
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

func wasmHeader() []byte {
	return []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
}

func wasmFuncType(params, results []byte) []byte {
	out := []byte{0x60}
	out = append(out, uleb128(uint32(len(params)))...)
	out = append(out, params...)
	out = append(out, uleb128(uint32(len(results)))...)
	out = append(out, results...)
	return out
}

func wasmFuncBody(locals []byte, instrs []byte) []byte {
	var body []byte
	body = append(body, locals...)
	body = append(body, instrs...)
	body = append(body, 0x0b) // end
	out := uleb128(uint32(len(body)))
	return append(out, body...)
}

const valI32 byte = 0x7f

// buildXORAndDropWasm constructs a module exporting:
//   - memory (1 page)
//   - process(ptr, len, cap) -> i32:
//     if len > 0 && mem[ptr] == 'X' (0x58) { return -1 }
//     for i := 0; i < len; i++ { mem[ptr+i] ^= 0x20 }
//     return len
func buildXORAndDropWasm() []byte {
	var mod []byte
	mod = append(mod, wasmHeader()...)

	// Type section: type 0 = (i32, i32, i32) -> (i32)
	t0 := wasmFuncType([]byte{valI32, valI32, valI32}, []byte{valI32})
	mod = append(mod, wasmSection(1, append([]byte{1}, t0...))...)

	// Function section: 1 func of type 0
	mod = append(mod, wasmSection(3, []byte{1, 0})...)

	// Memory section: 1 memory, min=1 page
	mod = append(mod, wasmSection(5, []byte{1, 0x00, 1})...)

	// Export section: "memory" (mem 0), "process" (func 0)
	var exp []byte
	exp = append(exp, 2)
	exp = append(exp, wasmStr("memory")...)
	exp = append(exp, 0x02, 0)
	exp = append(exp, wasmStr("process")...)
	exp = append(exp, 0x00, 0)
	mod = append(mod, wasmSection(7, exp)...)

	// Code section: local 3 = i (i32)
	locals := []byte{1, 1, valI32}
	var instr []byte
	// if len > 0 && mem[ptr] == 'X': return -1
	instr = append(instr,
		0x20, 1, // local.get 1 (len)
		0x41, 0, // i32.const 0
		0x4a,       // i32.gt_s
		0x04, 0x40, // if void
		0x20, 0, // local.get 0 (ptr)
		0x2d, 0, 0, // i32.load8_u align=0 offset=0
		0x41, // i32.const 'X' (signed LEB128)
	)
	instr = append(instr, sleb128('X')...)
	instr = append(instr,
		0x46,       // i32.eq
		0x04, 0x40, // if void
		0x41, 0x7f, // i32.const -1 (sleb128)
		0x0f, // return
		0x0b, // end inner if
		0x0b, // end outer if
	)
	// block $exit { loop $loop {
	//   br_if $exit (i >= len)
	//   mem[ptr+i] = mem[ptr+i] ^ 0x20
	//   i = i + 1
	//   br $loop
	// }}
	instr = append(instr,
		0x02, 0x40, // block void
		0x03, 0x40, // loop void
		0x20, 3, // local.get 3 (i)
		0x20, 1, // local.get 1 (len)
		0x4e,    // i32.ge_s
		0x0d, 1, // br_if 1 ($exit)
		// addr = ptr + i
		0x20, 0, 0x20, 3, 0x6a, // i32.add
		// val = mem[ptr+i] ^ 0x20
		0x20, 0, 0x20, 3, 0x6a,
		0x2d, 0, 0, // i32.load8_u
		0x41, 0x20, // i32.const 0x20
		0x73,       // i32.xor
		0x3a, 0, 0, // i32.store8
		// i = i + 1
		0x20, 3, 0x41, 1, 0x6a, 0x21, 3,
		0x0c, 0, // br 0 ($loop)
		0x0b, // end loop
		0x0b, // end block
		0x20, 1, // local.get 1 (len)
	)
	body := wasmFuncBody(locals, instr)
	mod = append(mod, wasmSection(10, append([]byte{1}, body...))...)
	return mod
}

// buildHostAndAllocWasm constructs a module that:
//   - imports darkoob.swap_endpoints(), darkoob.set_dst_port(i32), darkoob.set_meta(i32,i32,i32,i32)->i32
//   - exports memory (1 page), alloc(size)->1024, dealloc(ptr,size), process(ptr,len,cap)->len+1
//   - in process: swaps endpoints, sets dst_port=7777, writes "from"/"wasm" at mem[0..8], calls set_meta,
//     appends '!' at ptr+len, returns len+1.
func buildHostAndAllocWasm() []byte {
	var mod []byte
	mod = append(mod, wasmHeader()...)

	// Types:
	// 0: () -> ()
	// 1: (i32) -> ()
	// 2: (i32, i32, i32, i32) -> (i32)
	// 3: (i32) -> (i32)
	// 4: (i32, i32) -> ()
	// 5: (i32, i32, i32) -> (i32)
	var types []byte
	types = append(types, 6)
	types = append(types, wasmFuncType(nil, nil)...)
	types = append(types, wasmFuncType([]byte{valI32}, nil)...)
	types = append(types, wasmFuncType([]byte{valI32, valI32, valI32, valI32}, []byte{valI32})...)
	types = append(types, wasmFuncType([]byte{valI32}, []byte{valI32})...)
	types = append(types, wasmFuncType([]byte{valI32, valI32}, nil)...)
	types = append(types, wasmFuncType([]byte{valI32, valI32, valI32}, []byte{valI32})...)
	mod = append(mod, wasmSection(1, types)...)

	// Imports (func indices 0, 1, 2):
	var imp []byte
	imp = append(imp, 3)
	// func 0: darkoob.swap_endpoints (type 0)
	imp = append(imp, wasmStr("darkoob")...)
	imp = append(imp, wasmStr("swap_endpoints")...)
	imp = append(imp, 0x00, 0)
	// func 1: darkoob.set_dst_port (type 1)
	imp = append(imp, wasmStr("darkoob")...)
	imp = append(imp, wasmStr("set_dst_port")...)
	imp = append(imp, 0x00, 1)
	// func 2: darkoob.set_meta (type 2)
	imp = append(imp, wasmStr("darkoob")...)
	imp = append(imp, wasmStr("set_meta")...)
	imp = append(imp, 0x00, 2)
	mod = append(mod, wasmSection(2, imp)...)

	// Defined functions (indices 3=alloc, 4=dealloc, 5=process):
	mod = append(mod, wasmSection(3, []byte{3, 3, 4, 5})...)

	// Memory: 1 page
	mod = append(mod, wasmSection(5, []byte{1, 0x00, 1})...)

	// Exports: memory, alloc(3), dealloc(4), process(5)
	var exp []byte
	exp = append(exp, 4)
	exp = append(exp, wasmStr("memory")...)
	exp = append(exp, 0x02, 0)
	exp = append(exp, wasmStr("alloc")...)
	exp = append(exp, 0x00, 3)
	exp = append(exp, wasmStr("dealloc")...)
	exp = append(exp, 0x00, 4)
	exp = append(exp, wasmStr("process")...)
	exp = append(exp, 0x00, 5)
	mod = append(mod, wasmSection(7, exp)...)

	// Code section:
	// alloc: return 1024
	allocBody := wasmFuncBody([]byte{0}, append([]byte{0x41}, sleb128(1024)...))
	// dealloc: nop
	deallocBody := wasmFuncBody([]byte{0}, nil)
	// process:
	var proc []byte
	proc = append(proc, 0x10, 0) // call swap_endpoints
	proc = append(proc, 0x41)
	proc = append(proc, sleb128(7777)...)
	proc = append(proc, 0x10, 1) // call set_dst_port(7777)
	// Call set_meta(0, 4, 4, 4) where data segment puts "fromwasm" at offset 0
	proc = append(proc,
		0x41, 0, // key ptr=0
		0x41, 4, // key len=4
		0x41, 4, // val ptr=4
		0x41, 4, // val len=4
		0x10, 2, // call set_meta
		0x1a, // drop i32 result
	)
	// mem[ptr + len] = '!' (0x21)
	proc = append(proc,
		0x20, 0, 0x20, 1, 0x6a, // ptr + len
		0x41, 0x21, // '!'
		0x3a, 0, 0, // i32.store8
		0x20, 1, 0x41, 1, 0x6a, // return len + 1
	)
	procBody := wasmFuncBody([]byte{0}, proc)

	var code []byte
	code = append(code, 3)
	code = append(code, allocBody...)
	code = append(code, deallocBody...)
	code = append(code, procBody...)
	mod = append(mod, wasmSection(10, code)...)

	// Data section: active segment at memory 0, offset 0: "fromwasm"
	var data []byte
	data = append(data, 1)    // 1 segment
	data = append(data, 0x00) // active memory 0
	data = append(data, 0x41, 0, 0x0b)
	data = append(data, wasmStr("fromwasm")...)
	mod = append(mod, wasmSection(11, data)...)

	return mod
}

// buildInfiniteLoopWasm constructs a module whose process loops forever.
func buildInfiniteLoopWasm() []byte {
	var mod []byte
	mod = append(mod, wasmHeader()...)
	t0 := wasmFuncType([]byte{valI32, valI32, valI32}, []byte{valI32})
	mod = append(mod, wasmSection(1, append([]byte{1}, t0...))...)
	mod = append(mod, wasmSection(3, []byte{1, 0})...)
	mod = append(mod, wasmSection(5, []byte{1, 0x00, 1})...)

	var exp []byte
	exp = append(exp, 2)
	exp = append(exp, wasmStr("memory")...)
	exp = append(exp, 0x02, 0)
	exp = append(exp, wasmStr("process")...)
	exp = append(exp, 0x00, 0)
	mod = append(mod, wasmSection(7, exp)...)

	instr := []byte{
		0x03, 0x40, // loop void
		0x0c, 0, // br 0
		0x0b,    // end loop
		0x41, 0, // unreachable return 0
	}
	body := wasmFuncBody([]byte{0}, instr)
	mod = append(mod, wasmSection(10, append([]byte{1}, body...))...)
	return mod
}
