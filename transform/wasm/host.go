// Package wasm provides a pure-Go (CGO-free) WebAssembly module.Transformer
// powered by wazero's optimizing JIT compiler.
//
// # Guest Module ABI
//
// A Wasm module must export:
//   - "memory": linear memory
//   - "process" (or the custom name configured via WithEntry):
//     func(ptr i32, len i32, cap i32) -> i32
//
// Before invoking process, darkoob copies pkt.Payload into guest linear memory
// at [ptr, ptr+len) inside a buffer of capacity cap.
//
// Return value semantics:
//   - < 0 (e.g. -1): drop the packet (module.Drop).
//   - >= 0 (newLen): continue (module.Continue). Unless the guest replaced the
//     payload via darkoob.set_payload, darkoob reads [ptr, ptr+newLen) back as
//     the packet's new Payload (newLen must not exceed cap).
//
// Optional guest exports:
//   - "alloc(size i32) -> i32": allocate a scratch buffer in guest memory.
//   - "dealloc(ptr i32, size i32)": release a previous scratch buffer on growth.
//   - "_initialize()": WASI reactor initializer called once per instance.
//
// Optional host imports (from module "darkoob"):
//   - get_src_port() -> i32, set_src_port(port i32)
//   - get_dst_port() -> i32, set_dst_port(port i32)
//   - get_proto() -> i32, set_proto(proto i32)
//   - get_size() -> i32, set_size(size i32)
//   - get_src_ip(ptr i32, cap i32) -> i32, set_src_ip(ptr i32, len i32) -> i32
//   - get_dst_ip(ptr i32, cap i32) -> i32, set_dst_ip(ptr i32, len i32) -> i32
//   - swap_endpoints()
//   - set_payload(ptr i32, len i32) -> i32
//   - get_meta(kptr i32, klen i32, vptr i32, vcap i32) -> i32
//   - set_meta(kptr i32, klen i32, vptr i32, vlen i32) -> i32
//   - log(ptr i32, len i32)
package wasm

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"math"
	"net/netip"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"

	"github.com/mazdakn/darkoob/net/packet"
	"github.com/mazdakn/darkoob/net/proto"
)

type callStateKey struct{}

type callState struct {
	pkt             *packet.Packet
	payloadOverride bool
	logger          *slog.Logger
	moduleName      string
}

func withCallState(ctx context.Context, st *callState) context.Context {
	return context.WithValue(ctx, callStateKey{}, st)
}

func getCallState(ctx context.Context) *callState {
	st, _ := ctx.Value(callStateKey{}).(*callState)
	return st
}

func instantiateHostModule(ctx context.Context, rt wazero.Runtime) error {
	_, err := rt.NewHostModuleBuilder("darkoob").
		NewFunctionBuilder().WithFunc(hostGetSrcPort).Export("get_src_port").
		NewFunctionBuilder().WithFunc(hostSetSrcPort).Export("set_src_port").
		NewFunctionBuilder().WithFunc(hostGetDstPort).Export("get_dst_port").
		NewFunctionBuilder().WithFunc(hostSetDstPort).Export("set_dst_port").
		NewFunctionBuilder().WithFunc(hostGetProto).Export("get_proto").
		NewFunctionBuilder().WithFunc(hostSetProto).Export("set_proto").
		NewFunctionBuilder().WithFunc(hostGetSize).Export("get_size").
		NewFunctionBuilder().WithFunc(hostSetSize).Export("set_size").
		NewFunctionBuilder().WithFunc(hostGetSrcIP).Export("get_src_ip").
		NewFunctionBuilder().WithFunc(hostSetSrcIP).Export("set_src_ip").
		NewFunctionBuilder().WithFunc(hostGetDstIP).Export("get_dst_ip").
		NewFunctionBuilder().WithFunc(hostSetDstIP).Export("set_dst_ip").
		NewFunctionBuilder().WithFunc(hostSwapEndpoints).Export("swap_endpoints").
		NewFunctionBuilder().WithFunc(hostSetPayload).Export("set_payload").
		NewFunctionBuilder().WithFunc(hostGetMeta).Export("get_meta").
		NewFunctionBuilder().WithFunc(hostSetMeta).Export("set_meta").
		NewFunctionBuilder().WithFunc(hostLog).Export("log").
		Instantiate(ctx)
	return err
}

func hostGetSrcPort(ctx context.Context) int32 {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil {
		return -1
	}
	return int32(st.pkt.Src.Port())
}

func hostSetSrcPort(ctx context.Context, port uint32) {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil || port > math.MaxUint16 {
		return
	}
	st.pkt.Src = netip.AddrPortFrom(st.pkt.Src.Addr(), uint16(port))
}

func hostGetDstPort(ctx context.Context) int32 {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil {
		return -1
	}
	return int32(st.pkt.Dst.Port())
}

func hostSetDstPort(ctx context.Context, port uint32) {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil || port > math.MaxUint16 {
		return
	}
	st.pkt.Dst = netip.AddrPortFrom(st.pkt.Dst.Addr(), uint16(port))
}

func hostGetProto(ctx context.Context) int32 {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil {
		return -1
	}
	return int32(st.pkt.Proto)
}

func hostSetProto(ctx context.Context, p uint32) {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil || p > math.MaxUint8 {
		return
	}
	st.pkt.Proto = proto.Proto(p)
}

func hostGetSize(ctx context.Context) int32 {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil {
		return -1
	}
	return int32(st.pkt.Size)
}

func hostSetSize(ctx context.Context, size uint32) {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil {
		return
	}
	st.pkt.Size = size
}

func hostGetSrcIP(ctx context.Context, mod api.Module, ptr, capacity uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil || !st.pkt.Src.Addr().IsValid() {
		return -1
	}
	return writeGuestBytes(mod, ptr, capacity, []byte(st.pkt.Src.Addr().String()))
}

func hostSetSrcIP(ctx context.Context, mod api.Module, ptr, length uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil {
		return -1
	}
	raw, ok := mod.Memory().Read(ptr, length)
	if !ok {
		return -1
	}
	ip, err := netip.ParseAddr(string(raw))
	if err != nil {
		return -1
	}
	st.pkt.Src = netip.AddrPortFrom(ip, st.pkt.Src.Port())
	return 0
}

func hostGetDstIP(ctx context.Context, mod api.Module, ptr, capacity uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil || !st.pkt.Dst.Addr().IsValid() {
		return -1
	}
	return writeGuestBytes(mod, ptr, capacity, []byte(st.pkt.Dst.Addr().String()))
}

func hostSetDstIP(ctx context.Context, mod api.Module, ptr, length uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil {
		return -1
	}
	raw, ok := mod.Memory().Read(ptr, length)
	if !ok {
		return -1
	}
	ip, err := netip.ParseAddr(string(raw))
	if err != nil {
		return -1
	}
	st.pkt.Dst = netip.AddrPortFrom(ip, st.pkt.Dst.Port())
	return 0
}

func hostSwapEndpoints(ctx context.Context) {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil {
		return
	}
	st.pkt.Src, st.pkt.Dst = st.pkt.Dst, st.pkt.Src
	st.pkt.IngressIface, st.pkt.EgressIface = st.pkt.EgressIface, st.pkt.IngressIface
}

func hostSetPayload(ctx context.Context, mod api.Module, ptr, length uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil {
		return -1
	}
	raw, ok := mod.Memory().Read(ptr, length)
	if !ok {
		return -1
	}
	updatePayload(st.pkt, bytes.Clone(raw))
	st.payloadOverride = true
	return 0
}

func hostGetMeta(ctx context.Context, mod api.Module, kPtr, kLen, vPtr, vCap uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil {
		return -1
	}
	keyBytes, ok := mod.Memory().Read(kPtr, kLen)
	if !ok {
		return -1
	}
	val, exists := st.pkt.GetMeta(string(keyBytes))
	if !exists {
		return -1
	}
	return writeGuestBytes(mod, vPtr, vCap, []byte(fmt.Sprint(val)))
}

func hostSetMeta(ctx context.Context, mod api.Module, kPtr, kLen, vPtr, vLen uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.pkt == nil {
		return -1
	}
	keyBytes, ok := mod.Memory().Read(kPtr, kLen)
	if !ok || len(keyBytes) == 0 {
		return -1
	}
	valBytes, ok := mod.Memory().Read(vPtr, vLen)
	if !ok {
		return -1
	}
	st.pkt.SetMeta(string(keyBytes), string(valBytes))
	return 0
}

func hostLog(ctx context.Context, mod api.Module, ptr, length uint32) {
	st := getCallState(ctx)
	if st == nil || st.logger == nil {
		return
	}
	msg, ok := mod.Memory().Read(ptr, length)
	if !ok {
		return
	}
	st.logger.Debug("wasm transform log", "module", st.moduleName, "msg", string(msg))
}

func writeGuestBytes(mod api.Module, ptr, capacity uint32, data []byte) int32 {
	if uint64(len(data)) > uint64(capacity) {
		return -1
	}
	if !mod.Memory().Write(ptr, data) {
		return -1
	}
	return int32(len(data))
}

func updatePayload(pkt *packet.Packet, newPayload []byte) {
	oldLen := len(pkt.Payload)
	pkt.Payload = newPayload
	if pkt.Size == 0 {
		pkt.Size = uint32(len(newPayload))
		return
	}
	adjusted := int64(pkt.Size) + int64(len(newPayload)-oldLen)
	if adjusted < int64(len(newPayload)) {
		adjusted = int64(len(newPayload))
	}
	if adjusted > math.MaxUint32 {
		adjusted = math.MaxUint32
	}
	pkt.Size = uint32(adjusted)
}
