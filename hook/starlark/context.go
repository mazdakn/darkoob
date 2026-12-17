// Package starlark provides a hook.Hook implementation that runs a
// pre-compiled, sandboxed Starlark function against any module's capability-
// scoped hook.Context.
package starlark

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/hook"
	"github.com/mazdakn/darkoob/internal/starutil"
)

// starlarkContext exposes a capability-scoped *hook.Context to a Starlark hook
// script during a single Hook.Run invocation.
//
// Always-available attributes and methods:
//   - ctx.event: string event name
//   - ctx.module: string module name
//   - ctx.capabilities: sorted list of granted capability names
//   - ctx.has_cap(name): bool reporting whether capability name is granted
//
// Exposed when hook.CapRead is granted:
//   - ctx.fields: dict snapshot of module-provided fields
//   - ctx.get(key, default=None): look up a field by key
//   - ctx.has(key): bool reporting whether a field exists
//   - ctx.keys(): sorted list of field keys
//   - ctx.<field>: ergonomic attribute read for fields
//   - ctx.meta: dict snapshot of hook metadata
//   - ctx.get_meta(key, default=None): look up metadata by key
//
// Exposed when hook.CapWrite is granted:
//   - ctx.set(key, value): mutate a field (checked against WritableFields)
//   - ctx.writable_fields: sorted list of writable field names (or None if unrestricted)
//   - ctx.<field> = value: ergonomic attribute write
//
// Exposed when hook.CapMeta is granted:
//   - ctx.set_meta(key, value): set a metadata entry
//   - ctx.del_meta(key): remove a metadata entry
type starlarkContext struct {
	hctx   *hook.Context
	frozen bool
	capErr error
}

func (c *starlarkContext) deny(err error) error {
	if errors.Is(err, hook.ErrCapabilityDenied) && c.capErr == nil {
		c.capErr = err
	}
	return err
}

var (
	_ starlark.Value       = (*starlarkContext)(nil)
	_ starlark.HasAttrs    = (*starlarkContext)(nil)
	_ starlark.HasSetField = (*starlarkContext)(nil)
)

func (c *starlarkContext) String() string {
	return fmt.Sprintf("hook_context(event=%q, module=%q, caps=%q)", c.hctx.Event(), c.hctx.Module(), c.hctx.Capabilities().String())
}

func (c *starlarkContext) Type() string          { return "hook_context" }
func (c *starlarkContext) Freeze()               { c.frozen = true }
func (c *starlarkContext) Truth() starlark.Bool  { return starlark.True }
func (c *starlarkContext) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: hook_context") }

func (c *starlarkContext) requireCap(capFlag hook.Capability) error {
	if !c.hctx.HasCapability(capFlag) {
		return c.deny(hook.DeniedError(capFlag, c.hctx.Event()))
	}
	return nil
}

type contextAttrSpec struct {
	cap hook.Capability
	get func(*starlarkContext) starlark.Value
}

var contextAttrs = map[string]contextAttrSpec{
	"event":        {get: func(c *starlarkContext) starlark.Value { return starlark.String(c.hctx.Event()) }},
	"module":       {get: func(c *starlarkContext) starlark.Value { return starlark.String(c.hctx.Module()) }},
	"capabilities": {get: func(c *starlarkContext) starlark.Value { return stringsToStarlarkList(c.hctx.Capabilities().Names()) }},
	"has_cap":      {get: func(c *starlarkContext) starlark.Value { return starlark.NewBuiltin("hook_context.has_cap", c.methodHasCap) }},
	"fields":       {cap: hook.CapRead, get: func(c *starlarkContext) starlark.Value { return frozenGoMapToStarlarkDict(c.hctx.Fields()) }},
	"get":          {cap: hook.CapRead, get: func(c *starlarkContext) starlark.Value { return starlark.NewBuiltin("hook_context.get", c.methodGet) }},
	"has":          {cap: hook.CapRead, get: func(c *starlarkContext) starlark.Value { return starlark.NewBuiltin("hook_context.has", c.methodHas) }},
	"keys":         {cap: hook.CapRead, get: func(c *starlarkContext) starlark.Value { return starlark.NewBuiltin("hook_context.keys", c.methodKeys) }},
	"meta":         {cap: hook.CapRead, get: func(c *starlarkContext) starlark.Value { return frozenGoMapToStarlarkDict(c.hctx.Meta()) }},
	"get_meta":     {cap: hook.CapRead, get: func(c *starlarkContext) starlark.Value { return starlark.NewBuiltin("hook_context.get_meta", c.methodGetMeta) }},
	"set":          {cap: hook.CapWrite, get: func(c *starlarkContext) starlark.Value { return starlark.NewBuiltin("hook_context.set", c.methodSet) }},
	"writable_fields": {cap: hook.CapWrite, get: func(c *starlarkContext) starlark.Value {
		wf := c.hctx.WritableFields()
		if wf == nil {
			return starlark.None
		}
		return stringsToStarlarkList(wf)
	}},
	"set_meta": {cap: hook.CapMeta, get: func(c *starlarkContext) starlark.Value { return starlark.NewBuiltin("hook_context.set_meta", c.methodSetMeta) }},
	"del_meta": {cap: hook.CapMeta, get: func(c *starlarkContext) starlark.Value { return starlark.NewBuiltin("hook_context.del_meta", c.methodDelMeta) }},
	"flow": {get: func(c *starlarkContext) starlark.Value {
		if !c.hctx.HasFlow() {
			return starlark.None
		}
		return &starlarkFlow{parent: c}
	}},
}

func (c *starlarkContext) AttrNames() []string {
	seen := make(map[string]bool, len(contextAttrs))
	var out []string
	add := func(name string) {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}

	for name, spec := range contextAttrs {
		if spec.cap == hook.CapNone || c.hctx.HasCapability(spec.cap) {
			add(name)
		}
	}
	if c.hctx.HasCapability(hook.CapRead) {
		for _, k := range c.hctx.FieldKeys() {
			add(k)
		}
	}

	slices.Sort(out)
	return out
}

func (c *starlarkContext) Attr(name string) (starlark.Value, error) {
	if spec, ok := contextAttrs[name]; ok {
		if spec.cap != hook.CapNone {
			if err := c.requireCap(spec.cap); err != nil {
				return nil, err
			}
		}
		return spec.get(c), nil
	}
	if err := c.requireCap(hook.CapRead); err != nil {
		return nil, err
	}
	if v, ok := c.hctx.Field(name); ok {
		return goToStarlark(v), nil
	}
	return nil, starlark.NoSuchAttrError(fmt.Sprintf("hook_context has no attribute %q", name))
}

func (c *starlarkContext) SetField(name string, val starlark.Value) error {
	if c.frozen {
		return fmt.Errorf("cannot modify frozen hook context")
	}
	if _, reserved := contextAttrs[name]; reserved {
		return fmt.Errorf("hook_context attribute %q is read-only", name)
	}
	if err := c.requireCap(hook.CapWrite); err != nil {
		return err
	}
	goVal, err := starlarkToGo(val)
	if err != nil {
		return fmt.Errorf("hook_context.%s: %w", name, err)
	}
	return c.deny(c.hctx.SetField(name, goVal))
}

func (c *starlarkContext) methodHasCap(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "name", &name); err != nil {
		return nil, err
	}
	capFlag, ok := hook.ParseCapability(name)
	if !ok {
		return starlark.False, nil
	}
	return starlark.Bool(c.hctx.HasCapability(capFlag)), nil
}

func (c *starlarkContext) methodSet(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if c.frozen {
		return nil, fmt.Errorf("cannot modify frozen hook context")
	}
	var key string
	var val starlark.Value
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "value", &val); err != nil {
		return nil, err
	}
	goVal, err := starlarkToGo(val)
	if err != nil {
		return nil, fmt.Errorf("set(%q): %w", key, err)
	}
	if err := c.hctx.SetField(key, goVal); err != nil {
		return nil, c.deny(err)
	}
	return starlark.None, nil
}

func (c *starlarkContext) methodGet(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var key string
	var defVal starlark.Value = starlark.None
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "default?", &defVal); err != nil {
		return nil, err
	}
	v, ok := c.hctx.Field(key)
	if !ok {
		return defVal, nil
	}
	return goToStarlark(v), nil
}

func (c *starlarkContext) methodHas(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var key string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key); err != nil {
		return nil, err
	}
	return starlark.Bool(c.hctx.HasField(key)), nil
}

func (c *starlarkContext) methodKeys(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs); err != nil {
		return nil, err
	}
	return stringsToStarlarkList(c.hctx.FieldKeys()), nil
}

func (c *starlarkContext) methodGetMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var key string
	var defVal starlark.Value = starlark.None
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "default?", &defVal); err != nil {
		return nil, err
	}
	v, ok := c.hctx.GetMeta(key)
	if !ok {
		return defVal, nil
	}
	return goToStarlark(v), nil
}

func (c *starlarkContext) methodSetMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if c.frozen {
		return nil, fmt.Errorf("cannot modify frozen hook context")
	}
	var key string
	var val starlark.Value
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "value", &val); err != nil {
		return nil, err
	}
	goVal, err := starlarkToGo(val)
	if err != nil {
		return nil, fmt.Errorf("set_meta(%q): %w", key, err)
	}
	if err := c.hctx.SetMeta(key, goVal); err != nil {
		return nil, c.deny(err)
	}
	return starlark.None, nil
}

func (c *starlarkContext) methodDelMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if c.frozen {
		return nil, fmt.Errorf("cannot modify frozen hook context")
	}
	var key string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key); err != nil {
		return nil, err
	}
	if err := c.hctx.DelMeta(key); err != nil {
		return nil, c.deny(err)
	}
	return starlark.None, nil
}

// starlarkFlow exposes an attached flow's read-only attributes and shared
// metadata to Starlark hooks via ctx.flow, enforcing the parent Context's
// CapRead and CapMeta capabilities.
type starlarkFlow struct {
	parent *starlarkContext
}

var (
	_ starlark.Value    = (*starlarkFlow)(nil)
	_ starlark.HasAttrs = (*starlarkFlow)(nil)
)

func (f *starlarkFlow) String() string {
	if info, ok := f.parent.hctx.FlowInfo(); ok {
		return fmt.Sprintf("flow(id=%d, state=%q, direction=%q)", info.ID, info.State, info.Direction)
	}
	return "flow()"
}

func (f *starlarkFlow) Type() string          { return "flow" }
func (f *starlarkFlow) Freeze()               {}
func (f *starlarkFlow) Truth() starlark.Bool  { return starlark.True }
func (f *starlarkFlow) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: flow") }

type flowAttrSpec struct {
	cap hook.Capability
	get func(*starlarkFlow) starlark.Value
}

var flowAttrs = map[string]flowAttrSpec{
	"id": {cap: hook.CapRead, get: func(f *starlarkFlow) starlark.Value {
		info, _ := f.parent.hctx.FlowInfo()
		return starlark.MakeUint64(info.ID)
	}},
	"state": {cap: hook.CapRead, get: func(f *starlarkFlow) starlark.Value {
		info, _ := f.parent.hctx.FlowInfo()
		return starlark.String(info.State)
	}},
	"direction": {cap: hook.CapRead, get: func(f *starlarkFlow) starlark.Value {
		info, _ := f.parent.hctx.FlowInfo()
		return starlark.String(info.Direction)
	}},
	"fwd_packets": {cap: hook.CapRead, get: func(f *starlarkFlow) starlark.Value {
		info, _ := f.parent.hctx.FlowInfo()
		return starlark.MakeUint64(info.FwdPackets)
	}},
	"fwd_bytes": {cap: hook.CapRead, get: func(f *starlarkFlow) starlark.Value {
		info, _ := f.parent.hctx.FlowInfo()
		return starlark.MakeUint64(info.FwdBytes)
	}},
	"rev_packets": {cap: hook.CapRead, get: func(f *starlarkFlow) starlark.Value {
		info, _ := f.parent.hctx.FlowInfo()
		return starlark.MakeUint64(info.RevPackets)
	}},
	"rev_bytes": {cap: hook.CapRead, get: func(f *starlarkFlow) starlark.Value {
		info, _ := f.parent.hctx.FlowInfo()
		return starlark.MakeUint64(info.RevBytes)
	}},
	"meta":     {cap: hook.CapRead, get: func(f *starlarkFlow) starlark.Value { return frozenGoMapToStarlarkDict(f.parent.hctx.FlowMeta()) }},
	"get_meta": {cap: hook.CapRead, get: func(f *starlarkFlow) starlark.Value { return starlark.NewBuiltin("flow.get_meta", f.methodGetMeta) }},
	"set_meta": {cap: hook.CapMeta, get: func(f *starlarkFlow) starlark.Value { return starlark.NewBuiltin("flow.set_meta", f.methodSetMeta) }},
	"del_meta": {cap: hook.CapMeta, get: func(f *starlarkFlow) starlark.Value { return starlark.NewBuiltin("flow.del_meta", f.methodDelMeta) }},
}

func (f *starlarkFlow) AttrNames() []string {
	var out []string
	for name, spec := range flowAttrs {
		if spec.cap == hook.CapNone || f.parent.hctx.HasCapability(spec.cap) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func (f *starlarkFlow) Attr(name string) (starlark.Value, error) {
	spec, ok := flowAttrs[name]
	if !ok {
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("flow has no attribute %q", name))
	}
	if spec.cap != hook.CapNone {
		if err := f.parent.requireCap(spec.cap); err != nil {
			return nil, err
		}
	}
	return spec.get(f), nil
}

func (f *starlarkFlow) methodGetMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var key string
	var defVal starlark.Value = starlark.None
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "default?", &defVal); err != nil {
		return nil, err
	}
	v, ok := f.parent.hctx.GetFlowMeta(key)
	if !ok {
		return defVal, nil
	}
	return goToStarlark(v), nil
}

func (f *starlarkFlow) methodSetMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if f.parent.frozen {
		return nil, fmt.Errorf("cannot modify frozen hook context")
	}
	var key string
	var val starlark.Value
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key, "value", &val); err != nil {
		return nil, err
	}
	goVal, err := starlarkToGo(val)
	if err != nil {
		return nil, fmt.Errorf("flow.set_meta(%q): %w", key, err)
	}
	if err := f.parent.hctx.SetFlowMeta(key, goVal); err != nil {
		return nil, f.parent.deny(err)
	}
	return starlark.None, nil
}

func (f *starlarkFlow) methodDelMeta(_ *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if f.parent.frozen {
		return nil, fmt.Errorf("cannot modify frozen hook context")
	}
	var key string
	if err := starlark.UnpackArgs(fn.Name(), args, kwargs, "key", &key); err != nil {
		return nil, err
	}
	if err := f.parent.hctx.DelFlowMeta(key); err != nil {
		return nil, f.parent.deny(err)
	}
	return starlark.None, nil
}

func starlarkToGo(v starlark.Value) (any, error) {
	return starutil.ToGo(v, nil)
}

func stringsToStarlarkList(items []string) *starlark.List {
	elems := make([]starlark.Value, len(items))
	for i, s := range items {
		elems[i] = starlark.String(s)
	}
	return starlark.NewList(elems)
}

func frozenGoMapToStarlarkDict(m map[string]any) *starlark.Dict {
	d := goMapToStarlarkDict(m)
	d.Freeze()
	return d
}

func goMapToStarlarkDict(m map[string]any) *starlark.Dict {
	d := starlark.NewDict(len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		_ = d.SetKey(starlark.String(k), goToStarlark(m[k]))
	}
	return d
}

func goToStarlark(v any) starlark.Value {
	switch x := v.(type) {
	case nil:
		return starlark.None
	case bool:
		return starlark.Bool(x)
	case int:
		return starlark.MakeInt(x)
	case int8:
		return starlark.MakeInt(int(x))
	case int16:
		return starlark.MakeInt(int(x))
	case int32:
		return starlark.MakeInt(int(x))
	case int64:
		return starlark.MakeInt64(x)
	case uint:
		return starlark.MakeUint(x)
	case uint8:
		return starlark.MakeUint(uint(x))
	case uint16:
		return starlark.MakeUint(uint(x))
	case uint32:
		return starlark.MakeUint64(uint64(x))
	case uint64:
		return starlark.MakeUint64(x)
	case float32:
		return starlark.Float(x)
	case float64:
		return starlark.Float(x)
	case string:
		return starlark.String(x)
	case []byte:
		return starlark.String(x)
	case []any:
		elems := make([]starlark.Value, len(x))
		for i, item := range x {
			elems[i] = goToStarlark(item)
		}
		return starlark.NewList(elems)
	case []string:
		return stringsToStarlarkList(x)
	case map[string]any:
		return goMapToStarlarkDict(x)
	default:
		return starlark.String(fmt.Sprint(x))
	}
}
