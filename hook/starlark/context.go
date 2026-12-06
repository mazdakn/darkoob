// Package starlark provides a hook.Hook implementation that runs a
// pre-compiled, sandboxed Starlark function against any module's capability-
// scoped hook.Context.
package starlark

import (
	"errors"
	"fmt"
	"slices"

	"go.starlark.net/starlark"

	"github.com/mazdakn/darkoob/hook"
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

var reservedContextAttrs = []string{
	"capabilities",
	"del_meta",
	"event",
	"fields",
	"get",
	"get_meta",
	"has",
	"has_cap",
	"keys",
	"meta",
	"module",
	"set",
	"set_meta",
	"writable_fields",
}

func (c *starlarkContext) AttrNames() []string {
	seen := make(map[string]bool)
	var out []string
	add := func(names ...string) {
		for _, k := range names {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}

	add("capabilities", "event", "has_cap", "module")
	if c.hctx.HasCapability(hook.CapRead) {
		add("fields", "get", "get_meta", "has", "keys", "meta")
		add(c.hctx.FieldKeys()...)
	}
	if c.hctx.HasCapability(hook.CapWrite) {
		add("set", "writable_fields")
	}
	if c.hctx.HasCapability(hook.CapMeta) {
		add("del_meta", "set_meta")
	}

	slices.Sort(out)
	return out
}

func (c *starlarkContext) Attr(name string) (starlark.Value, error) {
	switch name {
	case "event":
		return starlark.String(c.hctx.Event()), nil
	case "module":
		return starlark.String(c.hctx.Module()), nil
	case "capabilities":
		names := c.hctx.Capabilities().Names()
		elems := make([]starlark.Value, len(names))
		for i, n := range names {
			elems[i] = starlark.String(n)
		}
		return starlark.NewList(elems), nil
	case "has_cap":
		return starlark.NewBuiltin("hook_context.has_cap", c.methodHasCap), nil

	case "fields":
		if !c.hctx.HasCapability(hook.CapRead) {
			return nil, c.deny(hook.DeniedError(hook.CapRead, c.hctx.Event()))
		}
		return goMapToStarlarkDict(c.hctx.Fields()), nil
	case "get":
		if !c.hctx.HasCapability(hook.CapRead) {
			return nil, c.deny(hook.DeniedError(hook.CapRead, c.hctx.Event()))
		}
		return starlark.NewBuiltin("hook_context.get", c.methodGet), nil
	case "has":
		if !c.hctx.HasCapability(hook.CapRead) {
			return nil, c.deny(hook.DeniedError(hook.CapRead, c.hctx.Event()))
		}
		return starlark.NewBuiltin("hook_context.has", c.methodHas), nil
	case "keys":
		if !c.hctx.HasCapability(hook.CapRead) {
			return nil, c.deny(hook.DeniedError(hook.CapRead, c.hctx.Event()))
		}
		return starlark.NewBuiltin("hook_context.keys", c.methodKeys), nil
	case "meta":
		if !c.hctx.HasCapability(hook.CapRead) {
			return nil, c.deny(hook.DeniedError(hook.CapRead, c.hctx.Event()))
		}
		return goMapToStarlarkDict(c.hctx.Meta()), nil
	case "get_meta":
		if !c.hctx.HasCapability(hook.CapRead) {
			return nil, c.deny(hook.DeniedError(hook.CapRead, c.hctx.Event()))
		}
		return starlark.NewBuiltin("hook_context.get_meta", c.methodGetMeta), nil

	case "set":
		if !c.hctx.HasCapability(hook.CapWrite) {
			return nil, c.deny(hook.DeniedError(hook.CapWrite, c.hctx.Event()))
		}
		return starlark.NewBuiltin("hook_context.set", c.methodSet), nil
	case "writable_fields":
		if !c.hctx.HasCapability(hook.CapWrite) {
			return nil, c.deny(hook.DeniedError(hook.CapWrite, c.hctx.Event()))
		}
		wf := c.hctx.WritableFields()
		if wf == nil {
			return starlark.None, nil
		}
		elems := make([]starlark.Value, len(wf))
		for i, k := range wf {
			elems[i] = starlark.String(k)
		}
		return starlark.NewList(elems), nil

	case "set_meta":
		if !c.hctx.HasCapability(hook.CapMeta) {
			return nil, c.deny(hook.DeniedError(hook.CapMeta, c.hctx.Event()))
		}
		return starlark.NewBuiltin("hook_context.set_meta", c.methodSetMeta), nil
	case "del_meta":
		if !c.hctx.HasCapability(hook.CapMeta) {
			return nil, c.deny(hook.DeniedError(hook.CapMeta, c.hctx.Event()))
		}
		return starlark.NewBuiltin("hook_context.del_meta", c.methodDelMeta), nil

	default:
		if !c.hctx.HasCapability(hook.CapRead) {
			return nil, c.deny(hook.DeniedError(hook.CapRead, c.hctx.Event()))
		}
		if v, ok := c.hctx.Field(name); ok {
			return goToStarlark(v), nil
		}
		return nil, starlark.NoSuchAttrError(fmt.Sprintf("hook_context has no attribute %q", name))
	}
}

func (c *starlarkContext) SetField(name string, val starlark.Value) error {
	if c.frozen {
		return fmt.Errorf("cannot modify frozen hook context")
	}
	if slices.Contains(reservedContextAttrs, name) {
		return fmt.Errorf("hook_context attribute %q is read-only", name)
	}
	if !c.hctx.HasCapability(hook.CapWrite) {
		return c.deny(hook.DeniedError(hook.CapWrite, c.hctx.Event()))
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
	keys := c.hctx.FieldKeys()
	elems := make([]starlark.Value, len(keys))
	for i, k := range keys {
		elems[i] = starlark.String(k)
	}
	return starlark.NewList(elems), nil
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

func starlarkToGo(v starlark.Value) (any, error) {
	switch x := v.(type) {
	case starlark.NoneType:
		return nil, nil
	case starlark.Bool:
		return bool(x), nil
	case starlark.Int:
		i, ok := x.Int64()
		if !ok {
			return nil, fmt.Errorf("integer %s out of int64 range", x.String())
		}
		return int(i), nil
	case starlark.Float:
		return float64(x), nil
	case starlark.String:
		return string(x), nil
	case *starlark.List:
		out := make([]any, x.Len())
		for i := range x.Len() {
			elem, err := starlarkToGo(x.Index(i))
			if err != nil {
				return nil, err
			}
			out[i] = elem
		}
		return out, nil
	case starlark.Tuple:
		out := make([]any, len(x))
		for i, item := range x {
			elem, err := starlarkToGo(item)
			if err != nil {
				return nil, err
			}
			out[i] = elem
		}
		return out, nil
	case *starlark.Dict:
		out := make(map[string]any, x.Len())
		for _, item := range x.Items() {
			k, ok := item[0].(starlark.String)
			if !ok {
				return nil, fmt.Errorf("dict keys must be strings, got %s", item[0].Type())
			}
			val, err := starlarkToGo(item[1])
			if err != nil {
				return nil, err
			}
			out[string(k)] = val
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported value type %s", v.Type())
	}
}

func goMapToStarlarkDict(m map[string]any) *starlark.Dict {
	d := starlark.NewDict(len(m))
	if len(m) == 0 {
		return d
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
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
		elems := make([]starlark.Value, len(x))
		for i, item := range x {
			elems[i] = starlark.String(item)
		}
		return starlark.NewList(elems)
	case map[string]any:
		return goMapToStarlarkDict(x)
	default:
		return starlark.String(fmt.Sprint(x))
	}
}
