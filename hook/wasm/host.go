// Package wasm provides a pure-Go (CGO-free) WebAssembly hook.Hook powered by
// wazero's optimizing JIT compiler.
//
// # Guest Module ABI
//
// A Wasm hook module must export:
//   - "hook" (or the custom name configured via WithEntry):
//     func() -> i32
//
// Return value semantics:
//   - < 0 (e.g. -1): deny the event (hook.Deny; requires hook.CapVerdict).
//   - >= 0 (e.g. 0): allow the event (hook.Allow).
//
// Optional guest exports:
//   - "memory": linear memory (required if invoking host functions that read or
//     write guest memory).
//   - "_initialize()": WASI reactor initializer called once per instance.
//
// Optional host imports (from module "darkoob"), capability-checked against
// the active hook.Context:
//   - get_event(ptr i32, cap i32) -> i32                       (always permitted)
//   - get_module(ptr i32, cap i32) -> i32                      (always permitted)
//   - has_cap(ptr i32, len i32) -> i32                         (always permitted)
//   - log(ptr i32, len i32)                                    (always permitted)
//   - has_field(kptr i32, klen i32) -> i32                     (CapRead)
//   - get_field(kptr i32, klen i32, vptr i32, vcap i32) -> i32 (CapRead)
//   - get_field_int(kptr i32, klen i32) -> i64                 (CapRead)
//   - get_meta(kptr i32, klen i32, vptr i32, vcap i32) -> i32  (CapRead)
//   - get_context_json(ptr i32, cap i32) -> i32                (includes fields/meta when CapRead)
//   - set_field(kptr i32, klen i32, vptr i32, vlen i32) -> i32 (CapWrite + WritableFields)
//   - set_field_int(kptr i32, klen i32, val i64) -> i32        (CapWrite + WritableFields)
//   - set_meta(kptr i32, klen i32, vptr i32, vlen i32) -> i32  (CapMeta)
//   - del_meta(kptr i32, klen i32) -> i32                      (CapMeta)
package wasm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"

	"github.com/mazdakn/darkoob/hook"
	"github.com/mazdakn/darkoob/internal/conv"
)

type callStateKey struct{}

type callState struct {
	hctx     *hook.Context
	logger   *slog.Logger
	hookName string
	capErr   error
}

func (s *callState) recordCapErr(err error) {
	if s != nil && s.capErr == nil && errors.Is(err, hook.ErrCapabilityDenied) {
		s.capErr = err
	}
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
		NewFunctionBuilder().WithFunc(hostGetEvent).Export("get_event").
		NewFunctionBuilder().WithFunc(hostGetModule).Export("get_module").
		NewFunctionBuilder().WithFunc(hostHasCap).Export("has_cap").
		NewFunctionBuilder().WithFunc(hostHasField).Export("has_field").
		NewFunctionBuilder().WithFunc(hostGetField).Export("get_field").
		NewFunctionBuilder().WithFunc(hostGetFieldInt).Export("get_field_int").
		NewFunctionBuilder().WithFunc(hostSetField).Export("set_field").
		NewFunctionBuilder().WithFunc(hostSetFieldInt).Export("set_field_int").
		NewFunctionBuilder().WithFunc(hostGetContextJSON).Export("get_context_json").
		NewFunctionBuilder().WithFunc(hostGetMeta).Export("get_meta").
		NewFunctionBuilder().WithFunc(hostSetMeta).Export("set_meta").
		NewFunctionBuilder().WithFunc(hostDelMeta).Export("del_meta").
		NewFunctionBuilder().WithFunc(hostLog).Export("log").
		Instantiate(ctx)
	return err
}

func hostGetEvent(ctx context.Context, mod api.Module, ptr, capacity uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.hctx == nil {
		return -1
	}
	return writeGuestBytes(mod, ptr, capacity, []byte(st.hctx.Event()))
}

func hostGetModule(ctx context.Context, mod api.Module, ptr, capacity uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.hctx == nil {
		return -1
	}
	return writeGuestBytes(mod, ptr, capacity, []byte(st.hctx.Module()))
}

func hostHasCap(ctx context.Context, mod api.Module, ptr, length uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.hctx == nil {
		return -1
	}
	name, ok := readGuestString(mod, ptr, length)
	if !ok {
		return -1
	}
	capFlag, ok := hook.ParseCapability(name)
	if !ok {
		return 0
	}
	if st.hctx.HasCapability(capFlag) {
		return 1
	}
	return 0
}

func hostHasField(ctx context.Context, mod api.Module, kPtr, kLen uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.hctx == nil {
		return -1
	}
	if !st.hctx.HasCapability(hook.CapRead) {
		st.recordCapErr(hook.DeniedError(hook.CapRead, st.hctx.Event()))
		return -1
	}
	key, ok := readGuestString(mod, kPtr, kLen)
	if !ok {
		return -1
	}
	if st.hctx.HasField(key) {
		return 1
	}
	return 0
}

func hostGetField(ctx context.Context, mod api.Module, kPtr, kLen, vPtr, vCap uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.hctx == nil {
		return -1
	}
	if !st.hctx.HasCapability(hook.CapRead) {
		st.recordCapErr(hook.DeniedError(hook.CapRead, st.hctx.Event()))
		return -1
	}
	key, ok := readGuestString(mod, kPtr, kLen)
	if !ok {
		return -1
	}
	val, exists := st.hctx.Field(key)
	if !exists {
		return -1
	}
	data, err := encodeFieldBytes(val)
	if err != nil {
		return -1
	}
	return writeGuestBytes(mod, vPtr, vCap, data)
}

func hostGetFieldInt(ctx context.Context, mod api.Module, kPtr, kLen uint32) int64 {
	st := getCallState(ctx)
	if st == nil || st.hctx == nil {
		return -1
	}
	if !st.hctx.HasCapability(hook.CapRead) {
		st.recordCapErr(hook.DeniedError(hook.CapRead, st.hctx.Event()))
		return -1
	}
	key, ok := readGuestString(mod, kPtr, kLen)
	if !ok {
		return -1
	}
	val, exists := st.hctx.Field(key)
	if !exists {
		return -1
	}
	n, ok := toInt64(val)
	if !ok {
		return -1
	}
	return n
}

func hostSetField(ctx context.Context, mod api.Module, kPtr, kLen, vPtr, vLen uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.hctx == nil {
		return -1
	}
	key, ok := readGuestString(mod, kPtr, kLen)
	if !ok || key == "" {
		return -1
	}
	val, ok := readGuestString(mod, vPtr, vLen)
	if !ok {
		return -1
	}
	if err := st.hctx.SetField(key, val); err != nil {
		st.recordCapErr(err)
		return -1
	}
	return 0
}

func hostSetFieldInt(ctx context.Context, mod api.Module, kPtr, kLen uint32, val int64) int32 {
	st := getCallState(ctx)
	if st == nil || st.hctx == nil {
		return -1
	}
	key, ok := readGuestString(mod, kPtr, kLen)
	if !ok || key == "" {
		return -1
	}
	if err := st.hctx.SetField(key, val); err != nil {
		st.recordCapErr(err)
		return -1
	}
	return 0
}

func hostGetContextJSON(ctx context.Context, mod api.Module, ptr, capacity uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.hctx == nil {
		return -1
	}
	snapshot := struct {
		Event        string         `json:"event"`
		Module       string         `json:"module"`
		Capabilities []string       `json:"capabilities,omitempty"`
		Fields       map[string]any `json:"fields,omitempty"`
		Meta         map[string]any `json:"meta,omitempty"`
	}{
		Event:        st.hctx.Event(),
		Module:       st.hctx.Module(),
		Capabilities: st.hctx.Capabilities().Names(),
	}
	if st.hctx.HasCapability(hook.CapRead) {
		snapshot.Fields = st.hctx.Fields()
		snapshot.Meta = st.hctx.Meta()
	}
	data, err := json.Marshal(snapshot)
	if err != nil {
		return -1
	}
	return writeGuestBytes(mod, ptr, capacity, data)
}

func hostGetMeta(ctx context.Context, mod api.Module, kPtr, kLen, vPtr, vCap uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.hctx == nil {
		return -1
	}
	if !st.hctx.HasCapability(hook.CapRead) {
		st.recordCapErr(hook.DeniedError(hook.CapRead, st.hctx.Event()))
		return -1
	}
	key, ok := readGuestString(mod, kPtr, kLen)
	if !ok {
		return -1
	}
	val, exists := st.hctx.GetMeta(key)
	if !exists {
		return -1
	}
	data, err := encodeFieldBytes(val)
	if err != nil {
		return -1
	}
	return writeGuestBytes(mod, vPtr, vCap, data)
}

func hostSetMeta(ctx context.Context, mod api.Module, kPtr, kLen, vPtr, vLen uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.hctx == nil {
		return -1
	}
	key, ok := readGuestString(mod, kPtr, kLen)
	if !ok || key == "" {
		return -1
	}
	val, ok := readGuestString(mod, vPtr, vLen)
	if !ok {
		return -1
	}
	if err := st.hctx.SetMeta(key, val); err != nil {
		st.recordCapErr(err)
		return -1
	}
	return 0
}

func hostDelMeta(ctx context.Context, mod api.Module, kPtr, kLen uint32) int32 {
	st := getCallState(ctx)
	if st == nil || st.hctx == nil {
		return -1
	}
	key, ok := readGuestString(mod, kPtr, kLen)
	if !ok {
		return -1
	}
	if err := st.hctx.DelMeta(key); err != nil {
		st.recordCapErr(err)
		return -1
	}
	return 0
}

func hostLog(ctx context.Context, mod api.Module, ptr, length uint32) {
	st := getCallState(ctx)
	if st == nil || st.logger == nil {
		return
	}
	msg, ok := readGuestString(mod, ptr, length)
	if !ok {
		return
	}
	st.logger.Debug("wasm hook log", "hook", st.hookName, "msg", msg)
}

func readGuestString(mod api.Module, ptr, length uint32) (string, bool) {
	mem := mod.Memory()
	if mem == nil {
		return "", false
	}
	raw, ok := mem.Read(ptr, length)
	if !ok {
		return "", false
	}
	return string(raw), true
}

func writeGuestBytes(mod api.Module, ptr, capacity uint32, data []byte) int32 {
	mem := mod.Memory()
	if mem == nil {
		return -1
	}
	if uint64(len(data)) > uint64(capacity) {
		return -1
	}
	if !mem.Write(ptr, data) {
		return -1
	}
	return int32(len(data))
}

func encodeFieldBytes(v any) ([]byte, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case []byte:
		return x, nil
	case string:
		return []byte(x), nil
	case map[string]any, []any, []string:
		return json.Marshal(x)
	default:
		return []byte(fmt.Sprint(x)), nil
	}
}

func toInt64(v any) (int64, bool) {
	if b, ok := v.(bool); ok {
		if b {
			return 1, true
		}
		return 0, true
	}
	n, err := conv.ToInt64(v)
	return n, err == nil
}
